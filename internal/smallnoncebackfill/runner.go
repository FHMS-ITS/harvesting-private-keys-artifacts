package smallnoncebackfill

import (
	"context"
	"fmt"
	"sync"

	v1 "bn/schemas/gen/go/biased_nonces/v1"
)

type Store interface {
	DistinctCorpusCurves(ctx context.Context) ([]int16, error)
	SignaturePartitions(ctx context.Context) ([]string, error)
	StreamPartition(ctx context.Context, partition string, fn func(keyID int64, r []byte) error) error
	LookupPubkeyByKeyID(ctx context.Context, keyID int64) (v1.Curve, v1.Algo, []byte, error)
	RefetchSmallNonceSig(ctx context.Context, keyID int64, r []byte) (sSig, msgHash []byte, source string, err error)
	SourceNormalized(ctx context.Context, source string) (bool, error)
	RecordSmallNonceBreak(ctx context.Context, curve v1.Curve, algo v1.Algo, pubkey []byte, source string, k int64, r, sSig, msgHash []byte, normalized bool) (bool, error)
}

type Filters interface {
	Curves() []int16
	Probe(curve int16, r []byte) bool
	Confirm(curve int16, r []byte) (k uint64, found bool, err error)
}

type Config struct {
	Concurrency   int
	FP            float64
	HighFactor    float64
	PartitionDone func(partition string) (bool, error)
	MarkDone      func(partition string) error
	Log           func(partition string, rows, hits, breaks uint64)
}

type Runner struct {
	store   Store
	filters Filters
	cfg     Config

	loaded map[int16]struct{}

	mu        sync.Mutex
	confirmed map[confirmKey]int64
	broken    map[int64]struct{}
	tally     *Tally
}

type confirmKey struct {
	curve int16
	r     string
}

func NewRunner(store Store, filters Filters, cfg Config) *Runner {
	if cfg.Concurrency < 1 {
		cfg.Concurrency = 1
	}
	loaded := make(map[int16]struct{}, len(filters.Curves()))
	for _, c := range filters.Curves() {
		loaded[c] = struct{}{}
	}
	return &Runner{
		store:     store,
		filters:   filters,
		cfg:       cfg,
		loaded:    loaded,
		confirmed: map[confirmKey]int64{},
		broken:    map[int64]struct{}{},
		tally:     NewTally(),
	}
}

func (r *Runner) Run(ctx context.Context) ([]CurveSummary, error) {
	present, err := r.store.DistinctCorpusCurves(ctx)
	if err != nil {
		return nil, err
	}
	loadedMap := make(map[int16]bool, len(r.loaded))
	for c := range r.loaded {
		loadedMap[c] = true
	}
	if missing := MissingCoverage(present, loadedMap); len(missing) > 0 {
		return nil, fmt.Errorf("small-nonce backfill: corpus curves %v are Bloom-capable but have no loaded filter; "+
			"build them before backfilling or they are silently unmeasured", missing)
	}

	parts, err := r.store.SignaturePartitions(ctx)
	if err != nil {
		return nil, err
	}

	partCh := make(chan string)
	var wg sync.WaitGroup
	var firstErr error
	var errOnce sync.Once
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()

	fail := func(e error) {
		errOnce.Do(func() { firstErr = e; cancel() })
	}

	for i := 0; i < r.cfg.Concurrency; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for p := range partCh {
				if err := r.processPartition(ctx, p); err != nil {
					fail(err)
					return
				}
			}
		}()
	}
	for _, p := range parts {
		select {
		case partCh <- p:
		case <-ctx.Done():
		}
	}
	close(partCh)
	wg.Wait()
	if firstErr != nil {
		return nil, firstErr
	}
	return r.tally.Summarize(r.cfg.FP, r.cfg.HighFactor), nil
}

func (r *Runner) processPartition(ctx context.Context, partition string) error {
	if r.cfg.PartitionDone != nil {
		done, err := r.cfg.PartitionDone(partition)
		if err != nil {
			return fmt.Errorf("check resume marker for %s: %w", partition, err)
		}
		if done {
			return nil
		}
	}

	var rows uint64
	hitRows := map[confirmKey]uint64{}
	candidates := map[int64][]byte{}

	err := r.store.StreamPartition(ctx, partition, func(keyID int64, r0 []byte) error {
		rows++
		hit := false
		for c := range r.loaded {
			if r.filters.Probe(c, r0) {
				hitRows[confirmKey{curve: c, r: string(r0)}]++
				hit = true
			}
		}
		if !hit {
			return nil
		}
		if r.isBroken(keyID) {
			return nil
		}
		if _, seen := candidates[keyID]; !seen {
			rr := make([]byte, len(r0))
			copy(rr, r0)
			candidates[keyID] = rr
		}
		return nil
	})
	if err != nil {
		return err
	}

	confirmedRs := map[confirmKey]struct{}{}
	breaksByCurve := map[int16]uint64{}
	var breaks uint64
	for keyID, r0 := range candidates {
		broke, curve, err := r.processCandidate(ctx, keyID, r0)
		if err != nil {
			return err
		}
		if curve != 0 {
			confirmedRs[confirmKey{curve: curve, r: string(r0)}] = struct{}{}
		}
		if broke {
			breaksByCurve[curve]++
			breaks++
		}
	}

	hits := map[int16]uint64{}
	for hk, n := range hitRows {
		hits[hk.curve] += n
	}
	confirmed := map[int16]uint64{}
	for hk := range confirmedRs {
		confirmed[hk.curve] += hitRows[hk]
	}

	r.mu.Lock()
	for c := range r.loaded {
		r.tally.Record(c, rows, hits[c], confirmed[c], breaksByCurve[c])
	}
	r.mu.Unlock()

	if r.cfg.Log != nil {
		var totalHits uint64
		for _, h := range hits {
			totalHits += h
		}
		r.cfg.Log(partition, rows, totalHits, breaks)
	}
	if r.cfg.MarkDone != nil {
		if err := r.cfg.MarkDone(partition); err != nil {
			return fmt.Errorf("mark partition %s done: %w", partition, err)
		}
	}
	return nil
}

func (r *Runner) processCandidate(ctx context.Context, keyID int64, rVal []byte) (bool, int16, error) {
	curve, algo, pubkey, err := r.store.LookupPubkeyByKeyID(ctx, keyID)
	if err != nil {
		return false, 0, err
	}
	cc := int16(curve)
	if _, ok := r.loaded[cc]; !ok {
		return false, 0, nil
	}
	if !r.filters.Probe(cc, rVal) {
		return false, 0, nil
	}

	k, found, err := r.confirmCached(cc, rVal)
	if err != nil {
		return false, 0, fmt.Errorf("small-nonce confirm (curve %d r=%x): %w", cc, rVal, err)
	}
	if !found {
		return false, 0, nil
	}

	sSig, msgHash, source, err := r.store.RefetchSmallNonceSig(ctx, keyID, rVal)
	if err != nil {
		return false, cc, err
	}
	normalized, err := r.store.SourceNormalized(ctx, source)
	if err != nil {
		return false, cc, err
	}
	broke, err := r.store.RecordSmallNonceBreak(ctx, curve, algo, pubkey, source, int64(k), rVal, sSig, msgHash, normalized)
	if err != nil {
		return false, cc, err
	}
	r.markBroken(keyID)
	return broke, cc, nil
}

func (r *Runner) confirmCached(curve int16, rVal []byte) (uint64, bool, error) {
	key := confirmKey{curve: curve, r: string(rVal)}
	r.mu.Lock()
	if k, ok := r.confirmed[key]; ok {
		r.mu.Unlock()
		return uint64(k), true, nil
	}
	r.mu.Unlock()

	k, found, err := r.filters.Confirm(curve, rVal)
	if err != nil {
		return 0, false, err
	}
	if found {
		r.mu.Lock()
		r.confirmed[key] = int64(k)
		r.mu.Unlock()
	}
	return k, found, nil
}

func (r *Runner) isBroken(keyID int64) bool {
	r.mu.Lock()
	_, ok := r.broken[keyID]
	r.mu.Unlock()
	return ok
}

func (r *Runner) markBroken(keyID int64) {
	r.mu.Lock()
	r.broken[keyID] = struct{}{}
	r.mu.Unlock()
}
