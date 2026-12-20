package smallprivatekeybackfill

import (
	"context"
	"fmt"
	"sync"

	"bn/internal/smallnoncebackfill"
	v1 "bn/schemas/gen/go/biased_nonces/v1"
)

type Store interface {
	DistinctCorpusCurves(ctx context.Context) ([]int16, error)
	PubkeyRelPages(ctx context.Context) (int64, error)
	StreamPubkeyCtidRange(ctx context.Context, loBlock, hiBlock int64, fn func(keyID int64, curve v1.Curve, algo v1.Algo, pubkey []byte) error) error
	RecordSmallPrivatekeyBreak(ctx context.Context, curve v1.Curve, algo v1.Algo, pubkey []byte, k uint64) (broke bool, nSources int, err error)
}

type Filters interface {
	Curves() []int16
	Probe(curve int16, probeKey []byte) bool
	Confirm(curve int16, probeKey []byte) (k uint64, found bool, err error)
}

type Config struct {
	Concurrency int
	FP          float64
	HighFactor  float64
	ProbeKey    func(curve v1.Curve, algo v1.Algo, pubkey []byte) ([]byte, error)
	Log         func(shard int, loBlock, hiBlock int64, scanned, hits, breaks uint64)
}

type Summary struct {
	Curves    []smallnoncebackfill.CurveSummary
	Malformed uint64
	Orphans   uint64
}

type Runner struct {
	store   Store
	filters Filters
	cfg     Config

	loaded map[int16]struct{}

	mu        sync.Mutex
	tally     *smallnoncebackfill.Tally
	malformed uint64
	orphans   uint64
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
		store:   store,
		filters: filters,
		cfg:     cfg,
		loaded:  loaded,
		tally:   smallnoncebackfill.NewTally(),
	}
}

func (r *Runner) Run(ctx context.Context) (Summary, error) {
	if r.cfg.ProbeKey == nil {
		return Summary{}, fmt.Errorf("small-privatekey backfill: no ProbeKey function configured")
	}
	present, err := r.store.DistinctCorpusCurves(ctx)
	if err != nil {
		return Summary{}, err
	}
	loadedMap := make(map[int16]bool, len(r.loaded))
	for c := range r.loaded {
		loadedMap[c] = true
	}
	if missing := smallnoncebackfill.MissingCoverage(present, loadedMap); len(missing) > 0 {
		return Summary{}, fmt.Errorf("small-privatekey backfill: corpus curves %v are Bloom-capable but have no "+
			"loaded filter; build them before backfilling or they are silently unmeasured", missing)
	}

	relpages, err := r.store.PubkeyRelPages(ctx)
	if err != nil {
		return Summary{}, err
	}
	n := int64(r.cfg.Concurrency)
	bounds := make([]int64, n+1)
	for i := int64(0); i <= n; i++ {
		bounds[i] = i * relpages / n
	}

	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	var wg sync.WaitGroup
	var firstErr error
	var errOnce sync.Once
	fail := func(e error) { errOnce.Do(func() { firstErr = e; cancel() }) }

	for i := 0; i < r.cfg.Concurrency; i++ {
		lo := bounds[i]
		hi := bounds[i+1]
		if i == r.cfg.Concurrency-1 {
			hi = -1
		}
		wg.Add(1)
		go func(shard int, lo, hi int64) {
			defer wg.Done()
			if err := r.processShard(ctx, shard, lo, hi); err != nil {
				fail(err)
			}
		}(i, lo, hi)
	}
	wg.Wait()
	if firstErr != nil {
		return Summary{}, firstErr
	}

	return Summary{
		Curves:    r.tally.Summarize(r.cfg.FP, r.cfg.HighFactor),
		Malformed: r.malformed,
		Orphans:   r.orphans,
	}, nil
}

type hit struct {
	keyID    int64
	curve    v1.Curve
	algo     v1.Algo
	pubkey   []byte
	probeKey []byte
}

func (r *Runner) processShard(ctx context.Context, shard int, loBlock, hiBlock int64) error {
	scanned := map[int16]uint64{}
	hits := map[int16]uint64{}
	var malformed uint64
	var buf []hit

	err := r.store.StreamPubkeyCtidRange(ctx, loBlock, hiBlock, func(keyID int64, curve v1.Curve, algo v1.Algo, pubkey []byte) error {
		cc := int16(curve)
		if _, ok := r.loaded[cc]; !ok {
			return nil
		}
		scanned[cc]++
		probeKey, perr := r.cfg.ProbeKey(curve, algo, pubkey)
		if perr != nil {
			malformed++
			return nil
		}
		if !r.filters.Probe(cc, probeKey) {
			return nil
		}
		hits[cc]++
		pk := make([]byte, len(pubkey))
		copy(pk, pubkey)
		rb := make([]byte, len(probeKey))
		copy(rb, probeKey)
		buf = append(buf, hit{keyID: keyID, curve: curve, algo: algo, pubkey: pk, probeKey: rb})
		return nil
	})
	if err != nil {
		return err
	}

	confirmed := map[int16]uint64{}
	breaks := map[int16]uint64{}
	var orphans uint64
	var totalBreaks uint64
	for _, h := range buf {
		cc := int16(h.curve)
		k, found, cerr := r.filters.Confirm(cc, h.probeKey)
		if cerr != nil {
			return fmt.Errorf("small-privatekey confirm (curve %d pubkey %x): %w", cc, h.pubkey, cerr)
		}
		if !found {
			continue
		}
		confirmed[cc]++
		broke, nSources, rerr := r.store.RecordSmallPrivatekeyBreak(ctx, h.curve, h.algo, h.pubkey, k)
		if rerr != nil {
			return rerr
		}
		if nSources == 0 {
			orphans++
			continue
		}
		if broke {
			breaks[cc]++
			totalBreaks++
		}
	}

	r.mu.Lock()
	for c := range r.loaded {
		r.tally.Record(c, scanned[c], hits[c], confirmed[c], breaks[c])
	}
	r.malformed += malformed
	r.orphans += orphans
	r.mu.Unlock()

	if r.cfg.Log != nil {
		var totalScanned, totalHits uint64
		for _, n := range scanned {
			totalScanned += n
		}
		for _, n := range hits {
			totalHits += n
		}
		r.cfg.Log(shard, loBlock, hiBlock, totalScanned, totalHits, totalBreaks)
	}
	return nil
}
