package backfill

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"reflect"
	"strconv"
	"sync"
	"sync/atomic"

	"github.com/vmihailenco/msgpack/v5"
	"golang.org/x/sync/errgroup"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/protobuf/proto"

	"bn/internal/backpressure"
	v1 "bn/schemas/gen/go/biased_nonces/v1"
)

type MsgpackArgs struct {
	From       string
	Source     string
	Curve      v1.Curve
	Algo       v1.Algo
	APIAddr    string
	Skip       int
	RatePerSec float64
	Gate       *backpressure.QueueGate
	Streams    int
}

type MsgpackSummary struct {
	BundlesSubmitted int
	BundlesAccepted  int
	BundlesRejected  int
	RejectsByReason  map[string]int
	SampleRejects    []string
}

const maxSampleRejects = 10

const maxBundleSigBytes = 48 << 20

const maxBundleSigCount = 10_000

const maxBackfillSendBytes = 64 << 20

type MsgpackRecord struct {
	Q   []byte             `msgpack:"Q"`
	Sig []MsgpackRecordSig `msgpack:"sig"`
}

type MsgpackRecordSig struct {
	H    []byte            `msgpack:"h"`
	R    []byte            `msgpack:"r"`
	S    []byte            `msgpack:"s"`
	NH   []byte            `msgpack:"nh"`
	Meta map[string]string `msgpack:"-"`
}

func (sig *MsgpackRecordSig) DecodeMsgpack(dec *msgpack.Decoder) error {
	n, err := dec.DecodeMapLen()
	if err != nil {
		return fmt.Errorf("decode sig map length: %w", err)
	}
	for i := 0; i < n; i++ {
		key, err := dec.DecodeString()
		if err != nil {
			return fmt.Errorf("decode sig map key: %w", err)
		}
		switch key {
		case "h":
			if sig.H, err = dec.DecodeBytes(); err != nil {
				return fmt.Errorf("decode sig h: %w", err)
			}
		case "r":
			if sig.R, err = dec.DecodeBytes(); err != nil {
				return fmt.Errorf("decode sig r: %w", err)
			}
		case "s":
			if sig.S, err = dec.DecodeBytes(); err != nil {
				return fmt.Errorf("decode sig s: %w", err)
			}
		case "nh":
			if sig.NH, err = dec.DecodeBytes(); err != nil {
				return fmt.Errorf("decode sig nh: %w", err)
			}
		default:
			v, err := dec.DecodeInterface()
			if err != nil {
				return fmt.Errorf("decode sig provenance %q: %w", key, err)
			}
			if sig.Meta == nil {
				sig.Meta = make(map[string]string)
			}
			sig.Meta[key] = metaString(v)
		}
	}
	return nil
}

func metaString(v interface{}) string {
	switch x := v.(type) {
	case nil:
		return ""
	case []byte:
		return hex.EncodeToString(x)
	case string:
		return x
	case bool:
		return strconv.FormatBool(x)
	}
	rv := reflect.ValueOf(v)
	switch rv.Kind() {
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64:
		return strconv.FormatInt(rv.Int(), 10)
	case reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64:
		return strconv.FormatUint(rv.Uint(), 10)
	case reflect.Float32, reflect.Float64:
		return strconv.FormatFloat(rv.Float(), 'f', -1, 64)
	default:
		return fmt.Sprintf("%v", v)
	}
}

func MsgpackRun(ctx context.Context, args MsgpackArgs, log *slog.Logger) (MsgpackSummary, error) {
	if err := validateMsgpackArgs(args); err != nil {
		return MsgpackSummary{}, err
	}
	pace, err := newPacer(args.RatePerSec)
	if err != nil {
		return MsgpackSummary{}, fmt.Errorf("--rate: %w", err)
	}
	defer pace.Stop()

	conn, err := grpc.NewClient(args.APIAddr,
		grpc.WithTransportCredentials(insecure.NewCredentials()),
		grpc.WithDefaultCallOptions(grpc.MaxCallSendMsgSize(maxBackfillSendBytes)),
	)
	if err != nil {
		return MsgpackSummary{}, fmt.Errorf("dial %s: %w", args.APIAddr, err)
	}
	defer conn.Close()
	client := v1.NewIngestServiceClient(conn)

	summary := MsgpackSummary{RejectsByReason: map[string]int{}}

	f, err := os.Open(args.From)
	if err != nil {
		return summary, fmt.Errorf("open %s: %w", args.From, err)
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return summary, fmt.Errorf("stat %s: %w", args.From, err)
	}
	cr := &countingReader{r: f}
	dec := msgpack.NewDecoder(bufio.NewReaderSize(cr, 16<<20))
	prog := newProgressTracker(info.Size(), log)

	streams := args.Streams
	type submitJob struct {
		submissionID string
		bundle       *v1.Bundle
		offset       int
	}
	work := make(chan submitJob, streams)
	var submitted int64
	var aggMu sync.Mutex

	g, gctx := errgroup.WithContext(ctx)
	for i := 0; i < streams; i++ {
		g.Go(func() error {
			stream, err := client.SubmitStream(gctx)
			if err != nil {
				return fmt.Errorf("open SubmitStream: %w", err)
			}
			for j := range work {
				req := &v1.SubmitRequest{
					SubmissionId: j.submissionID,
					Bundle:       j.bundle,
				}
				if err := stream.Send(req); err != nil {
					if errors.Is(err, io.EOF) {
						_, recvErr := stream.CloseAndRecv()
						return fmt.Errorf("send record %d: server closed stream: %w", j.offset, recvErr)
					}
					return fmt.Errorf("send record %d: %w", j.offset, err)
				}
				atomic.AddInt64(&submitted, 1)
			}
			resp, err := stream.CloseAndRecv()
			if err != nil {
				return fmt.Errorf("close SubmitStream: %w", err)
			}
			aggMu.Lock()
			summary.BundlesAccepted += int(resp.AcceptedCount)
			if resp.RejectedCount > 0 {
				summary.BundlesRejected += int(resp.RejectedCount)
				recordReject(&summary, resp.ErrorMessage)
			}
			aggMu.Unlock()
			return nil
		})
	}

	g.Go(func() error {
		defer close(work)
		offset := 0
		nextRecord := func() (*pendingRecord, error) {
			for {
				if offset < args.Skip {
					if err := dec.Skip(); err != nil {
						if errors.Is(err, io.EOF) {
							return nil, nil
						}
						return nil, fmt.Errorf("skip record %d: %w", offset, err)
					}
					prog.report(cr.n, int(atomic.LoadInt64(&submitted)))
					offset++
					continue
				}
				var rec MsgpackRecord
				if err := dec.Decode(&rec); err != nil {
					if errors.Is(err, io.EOF) {
						return nil, nil
					}
					return nil, fmt.Errorf("decode record %d: %w", offset, err)
				}
				prog.report(cr.n, int(atomic.LoadInt64(&submitted)))
				recOffset := offset
				offset++
				bundle, err := recordToBundle(rec, args.Curve, args.Algo, args.Source)
				if err != nil {
					aggMu.Lock()
					summary.BundlesRejected++
					recordReject(&summary, fmt.Sprintf("record %d: %s", recOffset, err.Error()))
					aggMu.Unlock()
					continue
				}
				chunks := splitBundleBySize(bundle, maxBundleSigBytes, maxBundleSigCount)
				if len(chunks) == 0 {
					return nil, fmt.Errorf("record %d produced no chunks (empty bundle past validation)", recOffset)
				}
				sigsLeft := 0
				for _, c := range chunks {
					sigsLeft += len(c.Signatures)
				}
				return &pendingRecord{
					submissionID: MsgpackSubmissionID(args.From, recOffset),
					offset:       recOffset,
					chunks:       chunks,
					sigsLeft:     sigsLeft,
				}, nil
			}
		}
		emitChunk := func(rc *pendingRecord, chunk *v1.Bundle) error {
			if err := args.Gate.Wait(gctx); err != nil {
				return err
			}
			if err := pace.Wait(gctx); err != nil {
				return err
			}
			select {
			case work <- submitJob{submissionID: rc.submissionID, bundle: chunk, offset: rc.offset}:
				return nil
			case <-gctx.Done():
				return gctx.Err()
			}
		}
		return interleaveChunks(interleaveWindowRecords, interleaveWindowMaxSigs, nextRecord, emitChunk)
	})

	if err := g.Wait(); err != nil {
		summary.BundlesSubmitted = int(atomic.LoadInt64(&submitted))
		return summary, err
	}
	summary.BundlesSubmitted = int(atomic.LoadInt64(&submitted))

	log.Info("backfill complete",
		"from", args.From,
		"submitted", summary.BundlesSubmitted,
		"accepted", summary.BundlesAccepted,
		"rejected", summary.BundlesRejected,
		"streams", streams,
	)
	return summary, nil
}

func validateMsgpackArgs(args MsgpackArgs) error {
	if args.From == "" {
		return errors.New("--from is required")
	}
	if args.Source == "" {
		return errors.New("--source is required")
	}
	if args.Curve == v1.Curve_CURVE_UNSPECIFIED {
		return errors.New("--curve is required (CURVE_UNSPECIFIED rejected)")
	}
	if args.Algo == v1.Algo_ALGO_UNSPECIFIED {
		return errors.New("--algo is required (ALGO_UNSPECIFIED rejected)")
	}
	if args.APIAddr == "" {
		return errors.New("--api-addr is required")
	}
	if args.Skip < 0 {
		return fmt.Errorf("--skip must be >= 0, got %d", args.Skip)
	}
	if args.Streams < 1 {
		return fmt.Errorf("Streams must be >= 1, got %d", args.Streams)
	}
	return nil
}

func recordToBundle(rec MsgpackRecord, curve v1.Curve, algo v1.Algo, source string) (*v1.Bundle, error) {
	if len(rec.Q) == 0 {
		return nil, errors.New("record has empty Q (pubkey)")
	}
	if len(rec.Sig) == 0 {
		return nil, errors.New("record has no sig entries")
	}
	sigs := make([]*v1.Signature, len(rec.Sig))
	isEdDSA := algo == v1.Algo_ALGO_EDDSA
	for i, s := range rec.Sig {
		if len(s.H) == 0 || len(s.R) == 0 || len(s.S) == 0 {
			return nil, fmt.Errorf("sig[%d] has empty h/r/s field", i)
		}
		sig := &v1.Signature{MsgHash: s.H, R: s.R, S: s.S, Metadata: s.Meta}
		if isEdDSA {
			if len(s.NH) == 0 {
				return nil, fmt.Errorf("sig[%d] EdDSA record missing nonce hash (nh)", i)
			}
			sig.EddsaNonceHash = s.NH
		} else if len(s.NH) != 0 {
			return nil, fmt.Errorf("sig[%d] non-EdDSA record carries a nonce hash (nh)", i)
		}
		sigs[i] = sig
	}
	return &v1.Bundle{
		Pubkey:     compressPubkey(rec.Q, curve),
		Curve:      curve,
		Algo:       algo,
		Source:     source,
		Signatures: sigs,
	}, nil
}

var coordBytes = map[v1.Curve]int{
	v1.Curve_CURVE_SECP256K1:       32,
	v1.Curve_CURVE_SECP256R1:       32,
	v1.Curve_CURVE_SECP384R1:       48,
	v1.Curve_CURVE_SECP521R1:       66,
	v1.Curve_CURVE_BRAINPOOLP256R1: 32,
	v1.Curve_CURVE_BRAINPOOLP384R1: 48,
	v1.Curve_CURVE_BRAINPOOLP512R1: 64,
}

func compressPubkey(q []byte, curve v1.Curve) []byte {
	c, ok := coordBytes[curve]
	if !ok {
		return q
	}
	var x, y []byte
	switch {
	case len(q) == 1+2*c && q[0] == 0x04:
		x, y = q[1:1+c], q[1+c:]
	case len(q) == 2*c:
		x, y = q[:c], q[c:]
	default:
		return q
	}
	out := make([]byte, 1+c)
	out[0] = 0x02 | (y[c-1] & 1)
	copy(out[1:], x)
	return out
}

func signatureWireBytes(s *v1.Signature) int {
	return proto.Size(s)
}

func splitBundleBySize(b *v1.Bundle, maxSigBytes, maxSigCount int) []*v1.Bundle {
	var chunks []*v1.Bundle
	var cur []*v1.Signature
	curBytes := 0
	flush := func() {
		if len(cur) == 0 {
			return
		}
		chunks = append(chunks, &v1.Bundle{
			Pubkey:     b.Pubkey,
			Curve:      b.Curve,
			Algo:       b.Algo,
			Source:     b.Source,
			Signatures: cur,
		})
		cur = nil
		curBytes = 0
	}
	for _, s := range b.Signatures {
		sz := signatureWireBytes(s)
		if len(cur) > 0 && (curBytes+sz > maxSigBytes || len(cur) >= maxSigCount) {
			flush()
		}
		cur = append(cur, s)
		curBytes += sz
	}
	flush()
	return chunks
}

func MsgpackSubmissionID(filePath string, recordOffset int) string {
	h := sha256.New()
	fmt.Fprintf(h, "%s\x00%d", filePath, recordOffset)
	return hex.EncodeToString(h.Sum(nil)[:16])
}

func recordReject(s *MsgpackSummary, message string) {
	if len(s.SampleRejects) < maxSampleRejects {
		s.SampleRejects = append(s.SampleRejects, message)
	}
	bucket := message
	if len(bucket) > 60 {
		bucket = bucket[:60]
	}
	s.RejectsByReason[bucket]++
}
