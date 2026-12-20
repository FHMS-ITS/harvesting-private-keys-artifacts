package worker

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"math/big"
	"sync"
	"sync/atomic"
	"time"

	"google.golang.org/protobuf/proto"

	"bn/internal/backpressure"
	"bn/internal/cache"
	"bn/internal/pgstore"
	"bn/internal/recover"
	"bn/internal/trivialcheck"
	"bn/internal/validate"
	v1 "bn/schemas/gen/go/biased_nonces/v1"
)

type sigStore interface {
	GetOrCreateKeyIDInserted(ctx context.Context, pubkey []byte, curve v1.Curve, algo v1.Algo) (int64, bool, error)
	ApplyIngestFast(ctx context.Context, u pgstore.IngestUpdate, inserted bool) (bool, pgstore.RecoveryCause, bool, error)
}

const (
	keyCacheCapacity = 1 << 20
	keyCacheShards   = 64
)

type Worker struct {
	pg      sigStore
	sources *cache.Sources
	log     *slog.Logger
	metrics *Metrics
	keys    *keyCache
	seq     atomic.Uint64
}

func New(pg sigStore, sources *cache.Sources, log *slog.Logger, metrics *Metrics) *Worker {
	w := &Worker{pg: pg, sources: sources, log: log, metrics: metrics, keys: newKeyCache(keyCacheCapacity, keyCacheShards)}
	w.seq.Store(uint64(time.Now().UnixNano()))
	return w
}

func (w *Worker) resolveKeyID(ctx context.Context, pubkey []byte, curve v1.Curve, algo v1.Algo) (keyID int64, inserted bool, err error) {
	if e, ok := w.keys.get(pubkey); ok {
		if e.curve != curve || e.algo != algo {
			return 0, false, fmt.Errorf(
				"pubkey already registered as curve=%d algo=%d, refusing to alias it to curve=%d algo=%d (a pubkey is one curve/algo)",
				int16(e.curve), int16(e.algo), int16(curve), int16(algo))
		}
		return e.keyID, false, nil
	}
	keyID, inserted, err = w.pg.GetOrCreateKeyIDInserted(ctx, pubkey, curve, algo)
	if err != nil {
		return 0, false, err
	}
	w.keys.put(pubkey, keyEntry{keyID: keyID, curve: curve, algo: algo})
	return keyID, inserted, nil
}

type permanentError struct{ err error }

func (e permanentError) Error() string { return e.err.Error() }
func (e permanentError) Unwrap() error { return e.err }

func permanent(err error) error { return permanentError{err} }

type Delivery interface {
	Body() []byte
	Ack() error
	Nack(requeue bool) error
}

func Adapt[D Delivery](ctx context.Context, in <-chan D) <-chan Delivery {
	out := make(chan Delivery)
	go func() {
		defer close(out)
		for d := range in {
			select {
			case out <- d:
			case <-ctx.Done():
				return
			}
		}
	}()
	return out
}

const slotCapacity = 8

func PrefetchFor(concurrency int) int { return concurrency * slotCapacity }

type slotJob struct {
	d Delivery
	b *v1.Bundle
}

type slot struct {
	mu     sync.Mutex
	queue  []slotJob
	wake   chan struct{}
	closed bool
}

func newSlot() *slot { return &slot{wake: make(chan struct{}, 1)} }

func (s *slot) push(j slotJob) {
	s.mu.Lock()
	s.queue = append(s.queue, j)
	s.mu.Unlock()
	s.ring()
}

func (s *slot) closeInput() {
	s.mu.Lock()
	s.closed = true
	s.mu.Unlock()
	s.ring()
}

func (s *slot) ring() {
	select {
	case s.wake <- struct{}{}:
	default:
	}
}

func (s *slot) pop() (j slotJob, ok, done bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.queue) > 0 {
		j = s.queue[0]
		s.queue[0] = slotJob{}
		s.queue = s.queue[1:]
		return j, true, false
	}
	return slotJob{}, false, s.closed
}

func (w *Worker) Run(ctx context.Context, deliveries <-chan Delivery, concurrency int, gate *backpressure.QueueGate) error {
	if concurrency < 1 {
		return fmt.Errorf("ingest worker: concurrency must be >= 1, got %d", concurrency)
	}
	slots := make([]*slot, concurrency)
	var wg sync.WaitGroup
	for i := range slots {
		slots[i] = newSlot()
		wg.Add(1)
		go func(s *slot) {
			defer wg.Done()
			for {
				j, ok, done := s.pop()
				if ok {
					w.process(ctx, j.d, j.b)
					continue
				}
				if done {
					return
				}
				<-s.wake
			}
		}(slots[i])
	}
	err := w.dispatch(ctx, deliveries, slots, gate)
	for _, s := range slots {
		s.closeInput()
	}
	wg.Wait()
	return err
}

func (w *Worker) dispatch(ctx context.Context, deliveries <-chan Delivery, slots []*slot, gate *backpressure.QueueGate) error {
	for {
		if err := gate.Wait(ctx); err != nil {
			return err
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case d, ok := <-deliveries:
			if !ok {
				return nil
			}
			req := new(v1.SubmitRequest)
			if err := proto.Unmarshal(d.Body(), req); err != nil {
				w.dispose(d, permanent(fmt.Errorf("unmarshal submission: %w", err)))
				continue
			}
			if req.Bundle == nil {
				w.dispose(d, permanent(fmt.Errorf("submission has no bundle")))
				continue
			}
			slots[slotIndex(req.Bundle.Pubkey, len(slots))].push(slotJob{d: d, b: req.Bundle})
		}
	}
}

func (w *Worker) process(ctx context.Context, d Delivery, b *v1.Bundle) {
	if err := w.handleBundle(ctx, b); err != nil {
		w.dispose(d, err)
		return
	}
	if err := d.Ack(); err != nil {
		w.log.Error("ack failed", "err", err)
	}
}

func (w *Worker) dispose(d Delivery, err error) {
	var perm permanentError
	if errors.As(err, &perm) {
		w.log.Error("dropping unprocessable message", "err", err)
		if nerr := d.Nack(false); nerr != nil {
			w.log.Error("nack failed", "err", nerr)
		}
		return
	}
	w.log.Warn("requeueing after transient error", "err", err)
	if nerr := d.Nack(true); nerr != nil {
		w.log.Error("nack failed", "err", nerr)
	}
}

func slotIndex(pubkey []byte, slots int) int {
	const (
		offsetBasis = 2166136261
		prime       = 16777619
	)
	h := uint32(offsetBasis)
	for _, b := range pubkey {
		h ^= uint32(b)
		h *= prime
	}
	return int(h % uint32(slots))
}

func (w *Worker) Handle(ctx context.Context, body []byte) error {
	req := new(v1.SubmitRequest)
	if err := proto.Unmarshal(body, req); err != nil {
		return permanent(fmt.Errorf("unmarshal submission: %w", err))
	}
	if req.Bundle == nil {
		return permanent(fmt.Errorf("submission has no bundle"))
	}
	return w.handleBundle(ctx, req.Bundle)
}

func (w *Worker) handleBundle(ctx context.Context, b *v1.Bundle) error {
	if err := validate.Structural(b); err != nil {
		return permanent(fmt.Errorf("invalid bundle: %w", err))
	}
	normalized, ok := w.sources.Normalized(b.Source)
	if !ok {
		return fmt.Errorf("source %q not in cache", b.Source)
	}

	if w.metrics != nil {
		w.metrics.BundleIngested.WithLabelValues(b.Source).Inc()
		w.metrics.SignatureIngested.
			WithLabelValues(b.Source, b.Curve.String(), b.Algo.String()).
			Add(float64(len(b.Signatures)))
	}

	keyID, inserted, err := w.resolveKeyID(ctx, b.Pubkey, b.Curve, b.Algo)
	if err != nil {
		return fmt.Errorf("resolve key_id: %w", err)
	}

	eng, ok := trivialcheck.EngineFor(b.Curve, b.Algo, normalized)
	if !ok {
		return permanent(fmt.Errorf("unsupported curve %d", b.Curve))
	}
	var findings []*recovery
	kd, err := findKEqualsD(eng, b.Pubkey, b.Signatures)
	if err != nil {
		return fmt.Errorf("k==d recovery: %w", err)
	}
	if kd != nil {
		findings = append(findings, kd)
	}
	kh, err := findHEqualsD(eng, b.Pubkey, b.Signatures)
	if err != nil {
		return fmt.Errorf("k==h recovery: %w", err)
	}
	if kh != nil {
		findings = append(findings, kh)
	}
	kqx, err := findKEqualsQx(eng, b.Pubkey, b.Signatures)
	if err != nil {
		return fmt.Errorf("k==qx recovery: %w", err)
	}
	if kqx != nil {
		findings = append(findings, kqx)
	}
	kqy, err := findKEqualsQy(eng, b.Pubkey, b.Signatures)
	if err != nil {
		return fmt.Errorf("k==qy recovery: %w", err)
	}
	if kqy != nil {
		findings = append(findings, kqy)
	}
	if priv, sigs, derr := findRecovery(eng, b.Pubkey, b.Signatures); derr != nil {
		return fmt.Errorf("dup-nonce recovery: %w", derr)
	} else if priv != nil {
		findings = append(findings, &recovery{priv: priv, sigs: sigs, cause: pgstore.CauseDupNonce})
	}
	var rec *recovery
	if len(findings) > 0 {
		rec = findings[0]
	}

	sigs := w.dedupSigs(b.Signatures)

	update := pgstore.IngestUpdate{
		Pubkey:         b.Pubkey,
		KeyID:          keyID,
		Source:         b.Source,
		Curve:          b.Curve,
		Algo:           b.Algo,
		Normalized:     normalized,
		Sigs:           sigs,
		PubkeyMetadata: b.GetPubkeyMetadata(),
	}
	if rec != nil {
		update.Recovered = rec.priv
		update.RecoveredCause = rec.cause
	}
	for _, f := range findings {
		update.ExhibitedClasses = append(update.ExhibitedClasses, pgstore.ClassFinding{
			Class: pgstore.BreakClassFor(f.cause),
			Sigs:  f.sigs,
		})
	}

	pgStart := time.Now()
	recoveredNow, recoveredCause, fastPath, err := w.pg.ApplyIngestFast(ctx, update, inserted)
	if err != nil {
		return fmt.Errorf("apply ingest: %w", err)
	}
	if w.metrics != nil {
		w.metrics.PGTxDuration.Observe(time.Since(pgStart).Seconds())
		ingestPath := "slow"
		if fastPath {
			ingestPath = "fast"
		}
		w.metrics.IngestPath.WithLabelValues(ingestPath).Inc()
		if recoveredNow {
			switch recoveredCause {
			case pgstore.CauseDupNonce:
				w.metrics.KeysStatusTransition.WithLabelValues("active", "broken_dupnonce").Inc()
			case pgstore.CauseKEqualD:
				w.metrics.KEqualsDRecovered.Inc()
			case pgstore.CauseNonceIsHash:
				w.metrics.NonceIsHashRecovered.Inc()
			case pgstore.CauseKEqualQx:
				w.metrics.KEqualsQxRecovered.Inc()
			case pgstore.CauseKEqualQy:
				w.metrics.KEqualsQyRecovered.Inc()
			case pgstore.CauseSmallNonce:
				w.metrics.SmallNonceRecovered.Inc()
			case pgstore.CauseSmallPrivatekey:
				w.metrics.SmallPrivatekeyRecovered.Inc()
			default:
				w.log.Error("ingest recovery with unmetered cause", "cause", int(recoveredCause))
			}
		}
	}
	return nil
}

func (w *Worker) dedupSigs(sigs []*v1.Signature) []pgstore.SigInsert {
	seen := make(map[string]struct{}, len(sigs))
	out := make([]pgstore.SigInsert, 0, len(sigs))
	for _, s := range sigs {
		key := string(s.R) + "\x00" + string(s.MsgHash)
		if _, dup := seen[key]; dup {
			continue
		}
		seen[key] = struct{}{}
		out = append(out, pgstore.SigInsert{R: s.R, S: s.S, MsgHash: s.MsgHash, Metadata: s.GetMetadata()})
	}
	n := uint64(len(out))
	base := w.seq.Add(n) - n
	for i := range out {
		out[i].IngestSeq = int64(base + uint64(i))
	}
	return out
}

type recovery struct {
	priv  []byte
	sigs  []pgstore.SignatureRef
	cause pgstore.RecoveryCause
}

func findKEqualsD(eng trivialcheck.Engine, pubkey []byte, sigs []*v1.Signature) (*recovery, error) {
	target, err := eng.KEqualsDTarget(pubkey)
	if err != nil {
		return nil, err
	}
	return findKEqualsCoordTarget(eng, pubkey, sigs, target, eng.KEqualsD, pgstore.CauseKEqualD)
}

func findKEqualsCoordTarget(
	eng trivialcheck.Engine, pubkey []byte, sigs []*v1.Signature, target *big.Int,
	recoverOne func([]byte, recover.Sig) ([]byte, bool, error), cause pgstore.RecoveryCause,
) (*recovery, error) {
	if target == nil {
		return nil, nil
	}
	var r big.Int
	for _, s := range sigs {
		if !eng.FilterMatch(&r, s.R, target) {
			continue
		}
		priv, ok, err := recoverOne(pubkey, recover.Sig{
			R:       new(big.Int).SetBytes(s.R),
			S:       new(big.Int).SetBytes(s.S),
			MsgHash: new(big.Int).SetBytes(s.MsgHash),
		})
		if err != nil {
			return nil, err
		}
		if ok {
			return &recovery{
				priv:  priv,
				sigs:  []pgstore.SignatureRef{{R: s.R, MsgHash: s.MsgHash}},
				cause: cause,
			}, nil
		}
	}
	return nil, nil
}

func findKEqualsQx(eng trivialcheck.Engine, pubkey []byte, sigs []*v1.Signature) (*recovery, error) {
	target, err := eng.KEqualsQxTarget(pubkey)
	if err != nil {
		return nil, err
	}
	return findKEqualsCoordTarget(eng, pubkey, sigs, target, eng.KEqualsQx, pgstore.CauseKEqualQx)
}

func findKEqualsQy(eng trivialcheck.Engine, pubkey []byte, sigs []*v1.Signature) (*recovery, error) {
	target, err := eng.KEqualsQyTarget(pubkey)
	if err != nil {
		return nil, err
	}
	return findKEqualsCoordTarget(eng, pubkey, sigs, target, eng.KEqualsQy, pgstore.CauseKEqualQy)
}

func findHEqualsD(eng trivialcheck.Engine, pubkey []byte, sigs []*v1.Signature) (*recovery, error) {
	for _, s := range sigs {
		priv, ok, err := eng.HEqualsD(pubkey, s)
		if err != nil {
			return nil, err
		}
		if ok {
			return &recovery{
				priv:  priv,
				sigs:  []pgstore.SignatureRef{{R: s.R, MsgHash: s.MsgHash}},
				cause: pgstore.CauseNonceIsHash,
			}, nil
		}
	}
	return nil, nil
}

type dupEntry struct{ s, m []byte }

const dupDistinctCap = 10

func dupCandidates(entries []dupEntry) []dupEntry {
	seen := make(map[string]struct{}, len(entries))
	out := make([]dupEntry, 0, dupDistinctCap)
	for _, e := range entries {
		if _, dup := seen[string(e.m)]; dup {
			continue
		}
		seen[string(e.m)] = struct{}{}
		out = append(out, e)
		if len(out) == dupDistinctCap {
			break
		}
	}
	return out
}

func findRecovery(eng trivialcheck.Engine, pubkey []byte, sigs []*v1.Signature) ([]byte, []pgstore.SignatureRef, error) {
	byR := map[string][]dupEntry{}
	for _, s := range sigs {
		byR[string(s.R)] = append(byR[string(s.R)], dupEntry{s.S, s.MsgHash})
	}
	for r, entries := range byR {
		entries = dupCandidates(entries)
		if len(entries) < 2 {
			continue
		}
		rBig := new(big.Int).SetBytes([]byte(r))
		for i := 0; i < len(entries); i++ {
			for j := i + 1; j < len(entries); j++ {
				priv, ok, err := eng.DupNonce(pubkey,
					recover.Sig{R: rBig, S: new(big.Int).SetBytes(entries[i].s), MsgHash: new(big.Int).SetBytes(entries[i].m)},
					recover.Sig{R: rBig, S: new(big.Int).SetBytes(entries[j].s), MsgHash: new(big.Int).SetBytes(entries[j].m)})
				if err != nil {
					return nil, nil, err
				}
				if ok {
					pair := []pgstore.SignatureRef{
						{R: []byte(r), MsgHash: entries[i].m},
						{R: []byte(r), MsgHash: entries[j].m},
					}
					return priv, pair, nil
				}
			}
		}
	}
	return nil, nil, nil
}
