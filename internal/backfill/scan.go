package backfill

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"

	"github.com/vmihailenco/msgpack/v5"

	v1 "bn/schemas/gen/go/biased_nonces/v1"
)

type ScanArgs struct {
	From       string
	Curve      v1.Curve
	Algo       v1.Algo
	Normalized bool
}

type ScanResult struct {
	Pubkeys           int64
	Signatures        int64
	Hist              map[int]int64
	MaxSignatureCount int
}

func validateScanArgs(args ScanArgs) error {
	if args.From == "" {
		return errors.New("--from is required")
	}
	if args.Curve == v1.Curve_CURVE_UNSPECIFIED {
		return errors.New("--curve is required (CURVE_UNSPECIFIED rejected)")
	}
	if args.Algo == v1.Algo_ALGO_UNSPECIFIED {
		return errors.New("--algo is required (ALGO_UNSPECIFIED rejected)")
	}
	return nil
}

func ScanRun(ctx context.Context, args ScanArgs, log *slog.Logger) (ScanResult, error) {
	if err := validateScanArgs(args); err != nil {
		return ScanResult{}, err
	}
	f, err := os.Open(args.From)
	if err != nil {
		return ScanResult{}, fmt.Errorf("open %s: %w", args.From, err)
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return ScanResult{}, fmt.Errorf("stat %s: %w", args.From, err)
	}
	return scanReader(ctx, f, info.Size(), log)
}

func scanReader(ctx context.Context, r io.Reader, size int64, log *slog.Logger) (ScanResult, error) {
	cr := &countingReader{r: r}
	dec := msgpack.NewDecoder(bufio.NewReaderSize(cr, 16<<20))
	prog := newProgressTracker(size, log)

	res := ScanResult{Hist: map[int]int64{}}
	for offset := 0; ; offset++ {
		if err := ctx.Err(); err != nil {
			return ScanResult{}, err
		}
		n, err := decodeDistinctCount(dec)
		if err != nil {
			if errors.Is(err, io.EOF) {
				break
			}
			return ScanResult{}, fmt.Errorf("decode record %d: %w", offset, err)
		}
		res.Pubkeys++
		res.Signatures += int64(n)
		res.Hist[n]++
		if n > res.MaxSignatureCount {
			res.MaxSignatureCount = n
		}
		prog.report(cr.n, int(res.Pubkeys))
	}
	return res, nil
}

func decodeDistinctCount(dec *msgpack.Decoder) (int, error) {
	var rec scanRecordDistinct
	if err := dec.Decode(&rec); err != nil {
		return 0, err
	}
	return distinctCount(rec.Sig), nil
}

type scanRecordDistinct struct {
	Sig []scanSigRMH `msgpack:"sig"`
}

type scanSigRMH struct {
	R []byte
	H []byte
}

func (s *scanSigRMH) DecodeMsgpack(dec *msgpack.Decoder) error {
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
		case "r":
			if s.R, err = dec.DecodeBytes(); err != nil {
				return fmt.Errorf("decode sig r: %w", err)
			}
		case "h":
			if s.H, err = dec.DecodeBytes(); err != nil {
				return fmt.Errorf("decode sig h: %w", err)
			}
		default:
			if err := dec.Skip(); err != nil {
				return fmt.Errorf("skip sig field %q: %w", key, err)
			}
		}
	}
	return nil
}

func distinctCount(sigs []scanSigRMH) int {
	if len(sigs) <= 1 {
		return len(sigs)
	}
	type key struct{ r, h string }
	seen := make(map[key]struct{}, len(sigs))
	for _, s := range sigs {
		seen[key{string(s.R), string(s.H)}] = struct{}{}
	}
	return len(seen)
}
