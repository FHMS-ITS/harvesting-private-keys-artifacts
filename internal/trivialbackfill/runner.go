package trivialbackfill

import (
	"context"
	"fmt"
	"math/big"
	"sync"

	bloom "github.com/bits-and-blooms/bloom/v3"

	"bn/internal/curve"
	"bn/internal/pgstore"
	"bn/internal/recover"
	"bn/internal/trivialcheck"
	v1 "bn/schemas/gen/go/biased_nonces/v1"
)

const bloomKeyWidth = 66

const defaultHeadroom = 1.5

type Store interface {
	PubkeyKeyIDRange(ctx context.Context) (loKeyID, hiKeyID int64, ok bool, err error)
	EstimatedPubkeyCount(ctx context.Context) (int64, bool, error)
	DistinctCorpusCurves(ctx context.Context) ([]int16, error)
	StreamPubkeys(ctx context.Context, loKeyID, hiKeyID int64, fn func(keyID int64, curve v1.Curve, algo v1.Algo, pubkey []byte) error) error
	SignaturePartitions(ctx context.Context) ([]string, error)
	StreamPartition(ctx context.Context, partition string, fn func(keyID int64, r []byte) error) error
	StreamPartitionWithHash(ctx context.Context, partition string, fn func(keyID int64, r, msgHash []byte) error) error
	LookupPubkeyByKeyID(ctx context.Context, keyID int64) (v1.Curve, v1.Algo, []byte, error)
	RefetchTrivialSigsPerSource(ctx context.Context, keyID int64, r []byte) ([]pgstore.TrivialSourceSig, error)
	RefetchKEqualsHSig(ctx context.Context, keyID int64, r, msgHash []byte) (sSig []byte, source string, err error)
	SourceNormalized(ctx context.Context, source string) (bool, error)
	RecordTrivialBreak(ctx context.Context, class pgstore.BreakClass, curve v1.Curve, algo v1.Algo, pubkey []byte, source string, priv []byte, replaySigs []pgstore.SignatureRef) (bool, error)
	RecordSmallNonceBreak(ctx context.Context, curve v1.Curve, algo v1.Algo, pubkey []byte, source string, k int64, r, sSig, msgHash []byte, normalized bool) (bool, error)
}

type SmallNonceFilters interface {
	Curves() []int16
	Probe(curve int16, r []byte) bool
	Confirm(curve int16, r []byte) (k uint64, found bool, err error)
}

type Config struct {
	ScanConcurrency  int
	BuildConcurrency int
	ReadConcurrency  int
	FP               float64
	ExpectedKeys     int64
	SizingHeadroom   float64
	SmallNonce       SmallNonceFilters
	IncludeKEqualsH  bool
	PartitionDone    func(partition string) (bool, error)
	MarkDone         func(partition string) error
	Log              func(partition string, rows, hits, breaks uint64)
	BuildLog         func(computeWorkers int, targets uint64, m, k uint)
}

type Summary struct {
	Rows     uint64
	Hits     uint64
	Resolved uint64
	Breaks   uint64
	ByClass  map[pgstore.BreakClass]uint64
	Targets  uint64
	FP       float64
}

type Runner struct {
	store  Store
	cfg    Config
	checks []check

	bloom       *bloom.BloomFilter
	probeCurves []v1.Curve

	smallNonce  SmallNonceFilters
	smallCurves []int16
	loadedSmall map[int16]bool

	khByCode     map[v1.Curve]khCurve
	khCurveArray []uint8
	khCurveLo    int64

	mu  sync.Mutex
	sum Summary
}

type khCurve struct {
	c curve.Curve
	n *big.Int
}

func NewRunner(store Store, cfg Config) *Runner {
	if cfg.ScanConcurrency < 1 {
		cfg.ScanConcurrency = 1
	}
	if cfg.BuildConcurrency < 1 {
		cfg.BuildConcurrency = 1
	}
	if cfg.ReadConcurrency < 1 {
		cfg.ReadConcurrency = 1
	}
	r := &Runner{
		store:  store,
		cfg:    cfg,
		checks: perKeyTargetChecks,
		sum:    Summary{ByClass: map[pgstore.BreakClass]uint64{}, FP: cfg.FP},
	}
	if cfg.SmallNonce != nil {
		r.smallNonce = cfg.SmallNonce
		r.smallCurves = cfg.SmallNonce.Curves()
		r.loadedSmall = make(map[int16]bool, len(r.smallCurves))
		for _, c := range r.smallCurves {
			r.loadedSmall[c] = true
		}
	}
	return r
}

func (r *Runner) Run(ctx context.Context) (Summary, error) {
	if err := r.buildTargetBloom(ctx); err != nil {
		return Summary{}, err
	}
	if err := r.scan(ctx); err != nil {
		return Summary{}, err
	}
	return r.summary(), nil
}

type shardRange struct{ lo, hi int64 }

func shardRanges(lo, hi int64, n int) []shardRange {
	if n < 1 {
		n = 1
	}
	total := hi - lo + 1
	if total < int64(n) {
		n = int(total)
	}
	out := make([]shardRange, n)
	for i := 0; i < n; i++ {
		out[i] = shardRange{
			lo: lo + int64(i)*total/int64(n),
			hi: lo + int64(i+1)*total/int64(n),
		}
	}
	return out
}

type pkItem struct {
	curve  v1.Curve
	algo   v1.Algo
	pubkey []byte
}

func (r *Runner) buildTargetBloom(ctx context.Context) error {
	lo, hi, ok, err := r.store.PubkeyKeyIDRange(ctx)
	if err != nil {
		return err
	}
	if !ok {
		m, k := bloom.EstimateParameters(1, r.cfg.FP)
		r.bloom = bloom.New(m, k)
		return nil
	}
	if err := r.resolveProbeCurves(ctx); err != nil {
		return err
	}

	nKeys, err := r.sizingKeyCount(ctx, lo, hi)
	if err != nil {
		return err
	}
	headroom := r.cfg.SizingHeadroom
	if headroom <= 0 {
		headroom = defaultHeadroom
	}
	nTargets := uint(float64(nKeys) * float64(len(r.checks)) * headroom)
	if nTargets < 1 {
		nTargets = 1
	}
	m, k := bloom.EstimateParameters(nTargets, r.cfg.FP)
	bf := bloom.New(m, k)

	if r.cfg.IncludeKEqualsH {
		r.khCurveLo = lo
		r.khCurveArray = make([]uint8, hi-lo+1)
	}

	cctx, cancel := context.WithCancel(ctx)
	defer cancel()
	var firstErr error
	var errOnce sync.Once
	fail := func(e error) { errOnce.Do(func() { firstErr = e; cancel() }) }

	pkCh := make(chan pkItem, 1024)
	keyCh := make(chan [bloomKeyWidth]byte, 4096)

	readShards := shardRanges(lo, hi, r.cfg.ReadConcurrency)
	var rwg sync.WaitGroup
	for _, sh := range readShards {
		rwg.Add(1)
		go func(sh shardRange) {
			defer rwg.Done()
			err := r.store.StreamPubkeys(cctx, sh.lo, sh.hi, func(keyID int64, curve v1.Curve, algo v1.Algo, pubkey []byte) error {
				if r.khCurveArray != nil {
					r.khCurveArray[keyID-r.khCurveLo] = uint8(curve)
				}
				pk := make([]byte, len(pubkey))
				copy(pk, pubkey)
				select {
				case pkCh <- pkItem{curve: curve, algo: algo, pubkey: pk}:
					return nil
				case <-cctx.Done():
					return cctx.Err()
				}
			})
			if err != nil {
				fail(err)
			}
		}(sh)
	}
	go func() { rwg.Wait(); close(pkCh) }()

	var cwg sync.WaitGroup
	for i := 0; i < r.cfg.BuildConcurrency; i++ {
		cwg.Add(1)
		go func() {
			defer cwg.Done()
			var arr [bloomKeyWidth]byte
			for item := range pkCh {
				eng, ok := trivialcheck.EngineFor(item.curve, item.algo, false)
				if !ok {
					fail(fmt.Errorf("build target bloom: unrecognised curve %d algo %d", item.curve, item.algo))
					return
				}
				for _, c := range r.checks {
					t, terr := c.target(eng, item.pubkey)
					if terr != nil {
						fail(fmt.Errorf("build target bloom: class %d target (pubkey=%x): %w", c.class, item.pubkey, terr))
						return
					}
					if t == nil {
						continue
					}
					t.FillBytes(arr[:])
					select {
					case keyCh <- arr:
					case <-cctx.Done():
						return
					}
				}
			}
		}()
	}
	go func() { cwg.Wait(); close(keyCh) }()

	var totalAdded uint64
	writerDone := make(chan struct{})
	go func() {
		defer close(writerDone)
		for key := range keyCh {
			bf.Add(key[:])
			totalAdded++
		}
	}()
	<-writerDone

	if firstErr != nil {
		return firstErr
	}
	if totalAdded > uint64(nTargets) {
		return fmt.Errorf("target bloom undersized: loaded %d targets but sized for %d — "+
			"re-run after `ANALYZE bn.pubkeys` or pass a higher --expected-keys", totalAdded, nTargets)
	}

	r.bloom = bf
	r.sum.Targets = totalAdded
	if r.cfg.BuildLog != nil {
		r.cfg.BuildLog(r.cfg.BuildConcurrency, totalAdded, m, k)
	}
	return nil
}

func (r *Runner) resolveProbeCurves(ctx context.Context) error {
	curves, err := r.store.DistinctCorpusCurves(ctx)
	if err != nil {
		return err
	}
	r.probeCurves = r.probeCurves[:0]
	r.khByCode = map[v1.Curve]khCurve{}
	var haveW, haveE bool
	for _, c := range curves {
		cv := v1.Curve(c)
		edwards, err := trivialcheck.IsEdwards(cv)
		if err != nil {
			return fmt.Errorf("build target bloom: corpus %w", err)
		}
		if edwards && !haveE {
			r.probeCurves = append(r.probeCurves, cv)
			haveE = true
		}
		if !edwards {
			if !haveW {
				r.probeCurves = append(r.probeCurves, cv)
				haveW = true
			}
			if r.cfg.IncludeKEqualsH {
				wc, ok := curve.FromInt(int(cv))
				if !ok {
					return fmt.Errorf("k==h backfill: unrecognised Weierstrass curve %d", cv)
				}
				r.khByCode[cv] = khCurve{c: wc, n: wc.Order()}
			}
		}
	}
	return nil
}

func (r *Runner) sizingKeyCount(ctx context.Context, lo, hi int64) (int64, error) {
	if r.cfg.ExpectedKeys > 0 {
		return r.cfg.ExpectedKeys, nil
	}
	if n, ok, err := r.store.EstimatedPubkeyCount(ctx); err != nil {
		return 0, err
	} else if ok && n > 0 {
		return n, nil
	}
	return hi - lo + 1, nil
}

func (r *Runner) scan(ctx context.Context) error {
	parts, err := r.store.SignaturePartitions(ctx)
	if err != nil {
		return err
	}

	cctx, cancel := context.WithCancel(ctx)
	defer cancel()
	var firstErr error
	var errOnce sync.Once
	fail := func(e error) { errOnce.Do(func() { firstErr = e; cancel() }) }

	var khCh chan khRow
	var khPoolWg sync.WaitGroup
	if r.cfg.IncludeKEqualsH {
		khCh = make(chan khRow, 4096)
		for i := 0; i < r.cfg.BuildConcurrency; i++ {
			khPoolWg.Add(1)
			go func() {
				defer khPoolWg.Done()
				r.khWork(khCh, fail)
			}()
		}
	}

	partCh := make(chan string)
	var wg sync.WaitGroup
	for i := 0; i < r.cfg.ScanConcurrency; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for p := range partCh {
				var perr error
				if r.cfg.IncludeKEqualsH {
					perr = r.processPartitionKH(cctx, p, khCh)
				} else {
					perr = r.processPartition(cctx, p)
				}
				if perr != nil {
					fail(perr)
					return
				}
			}
		}()
	}
	for _, p := range parts {
		select {
		case partCh <- p:
		case <-cctx.Done():
		}
	}
	close(partCh)
	wg.Wait()
	if khCh != nil {
		close(khCh)
		khPoolWg.Wait()
	}
	return firstErr
}

type candidate struct {
	keyID  int64
	r      []byte
	target bool
	small  bool
}

type partTally struct {
	rows, hits, resolved, breaks uint64
	byClass                      map[pgstore.BreakClass]uint64
}

func newPartTally() *partTally {
	return &partTally{byClass: map[pgstore.BreakClass]uint64{}}
}

func (t *partTally) add(res candResult) {
	if res.resolved {
		t.resolved++
	}
	t.breaks += res.breaks
	for cls, n := range res.byClass {
		t.byClass[cls] += n
	}
}

func (r *Runner) resumeSkip(partition string) (bool, error) {
	if r.cfg.PartitionDone == nil {
		return false, nil
	}
	done, err := r.cfg.PartitionDone(partition)
	if err != nil {
		return false, fmt.Errorf("check resume marker for %s: %w", partition, err)
	}
	return done, nil
}

func (r *Runner) finishPartition(partition string, t *partTally) error {
	r.mu.Lock()
	r.sum.Rows += t.rows
	r.sum.Hits += t.hits
	r.sum.Resolved += t.resolved
	r.sum.Breaks += t.breaks
	for cls, n := range t.byClass {
		r.sum.ByClass[cls] += n
	}
	r.mu.Unlock()

	if r.cfg.Log != nil {
		r.cfg.Log(partition, t.rows, t.hits, t.breaks)
	}
	if r.cfg.MarkDone != nil {
		if err := r.cfg.MarkDone(partition); err != nil {
			return fmt.Errorf("mark partition %s done: %w", partition, err)
		}
	}
	return nil
}

func (r *Runner) resolveCandidates(ctx context.Context, candidates map[string]candidate, t *partTally) error {
	for _, cand := range candidates {
		res, err := r.processCandidate(ctx, cand)
		if err != nil {
			return err
		}
		t.add(res)
	}
	return nil
}

func bufferHit(candidates map[string]candidate, keyID int64, r0 []byte, tgt, sml bool) bool {
	if !tgt && !sml {
		return false
	}
	key := candidateKey(keyID, r0)
	c, seen := candidates[key]
	if !seen {
		rr := make([]byte, len(r0))
		copy(rr, r0)
		c = candidate{keyID: keyID, r: rr}
	}
	c.target = c.target || tgt
	c.small = c.small || sml
	candidates[key] = c
	return true
}

func (r *Runner) processPartition(ctx context.Context, partition string) error {
	if skip, err := r.resumeSkip(partition); err != nil || skip {
		return err
	}

	t := newPartTally()
	candidates := map[string]candidate{}
	var scratch big.Int
	var buf [bloomKeyWidth]byte
	err := r.store.StreamPartition(ctx, partition, func(keyID int64, r0 []byte) error {
		t.rows++
		tgt, err := r.probeTarget(&scratch, buf[:], r0)
		if err != nil {
			return err
		}
		if bufferHit(candidates, keyID, r0, tgt, r.probeSmall(r0)) {
			t.hits++
		}
		return nil
	})
	if err != nil {
		return err
	}
	if err := r.resolveCandidates(ctx, candidates, t); err != nil {
		return err
	}
	return r.finishPartition(partition, t)
}

type khPartState struct {
	wg      sync.WaitGroup
	mu      sync.Mutex
	matches []khCandidate
}

type khRow struct {
	keyID   int64
	r       []byte
	msgHash []byte
	part    *khPartState
}

type khCandidate struct {
	keyID   int64
	r       []byte
	msgHash []byte
}

func (r *Runner) processPartitionKH(ctx context.Context, partition string, khCh chan<- khRow) error {
	if skip, err := r.resumeSkip(partition); err != nil || skip {
		return err
	}

	t := newPartTally()
	candidates := map[string]candidate{}
	part := &khPartState{}

	var scratch big.Int
	var buf [bloomKeyWidth]byte
	serr := r.store.StreamPartitionWithHash(ctx, partition, func(keyID int64, r0, msgHash []byte) error {
		t.rows++
		tgt, err := r.probeTarget(&scratch, buf[:], r0)
		if err != nil {
			return err
		}
		if bufferHit(candidates, keyID, r0, tgt, r.probeSmall(r0)) {
			t.hits++
		}
		rr := make([]byte, len(r0))
		copy(rr, r0)
		mm := make([]byte, len(msgHash))
		copy(mm, msgHash)
		part.wg.Add(1)
		select {
		case khCh <- khRow{keyID: keyID, r: rr, msgHash: mm, part: part}:
			return nil
		case <-ctx.Done():
			part.wg.Done()
			return ctx.Err()
		}
	})
	if serr != nil {
		return serr
	}

	part.wg.Wait()

	if err := r.resolveCandidates(ctx, candidates, t); err != nil {
		return err
	}
	for _, kc := range part.matches {
		res, err := r.processKHCandidate(ctx, kc)
		if err != nil {
			return err
		}
		t.add(res)
	}
	return r.finishPartition(partition, t)
}

func (r *Runner) khWork(khCh <-chan khRow, fail func(error)) {
	var h, k, rInt, mod big.Int
	for row := range khCh {
		r.khTestRow(&h, &k, &rInt, &mod, row, fail)
		row.part.wg.Done()
	}
}

func (r *Runner) khTestRow(h, k, rInt, mod *big.Int, row khRow, fail func(error)) {
	idx := row.keyID - r.khCurveLo
	if idx < 0 || idx >= int64(len(r.khCurveArray)) {
		fail(fmt.Errorf("k==h: key_id %d outside the pubkey side-array range", row.keyID))
		return
	}
	kc, ok := r.khByCode[v1.Curve(r.khCurveArray[idx])]
	if !ok {
		return
	}
	h.SetBytes(row.msgHash)
	rInt.SetBytes(row.r)
	k.Mod(h, kc.n)
	if k.Sign() == 0 {
		return
	}
	p := kc.c.ScalarMulGenerator(k)
	if p.Infinity {
		return
	}
	mod.Mod(p.X, kc.n)
	if rInt.Cmp(mod) == 0 || rInt.Cmp(p.X) == 0 {
		row.part.mu.Lock()
		row.part.matches = append(row.part.matches, khCandidate{keyID: row.keyID, r: row.r, msgHash: row.msgHash})
		row.part.mu.Unlock()
	}
}

func (r *Runner) processKHCandidate(ctx context.Context, kc khCandidate) (candResult, error) {
	curveCode, algo, pubkey, err := r.store.LookupPubkeyByKeyID(ctx, kc.keyID)
	if err != nil {
		return candResult{}, err
	}
	edwards, err := trivialcheck.IsEdwards(curveCode)
	if err != nil {
		return candResult{}, err
	}
	if edwards {
		return candResult{}, nil
	}
	sSig, source, err := r.store.RefetchKEqualsHSig(ctx, kc.keyID, kc.r, kc.msgHash)
	if err != nil {
		return candResult{}, err
	}
	normalized, err := r.store.SourceNormalized(ctx, source)
	if err != nil {
		return candResult{}, err
	}
	eng, ok := trivialcheck.EngineFor(curveCode, algo, normalized)
	if !ok {
		return candResult{}, fmt.Errorf("unrecognised curve %d algo %d for key_id %d", curveCode, algo, kc.keyID)
	}
	priv, ok, err := eng.HEqualsD(pubkey, &v1.Signature{R: kc.r, S: sSig, MsgHash: kc.msgHash})
	if err != nil {
		return candResult{}, fmt.Errorf("k==h recover (key_id %d r=%x): %w", kc.keyID, kc.r, err)
	}
	res := candResult{byClass: map[pgstore.BreakClass]uint64{}}
	if !ok {
		return res, nil
	}
	res.resolved = true
	broke, err := r.store.RecordTrivialBreak(ctx, pgstore.ClassKEqualH, curveCode, algo, pubkey, source, priv,
		[]pgstore.SignatureRef{{R: kc.r, MsgHash: kc.msgHash}})
	if err != nil {
		return candResult{}, err
	}
	res.byClass[pgstore.ClassKEqualH]++
	if broke {
		res.breaks++
	}
	return res, nil
}

func (r *Runner) probeTarget(scratch *big.Int, buf []byte, r0 []byte) (bool, error) {
	for _, pc := range r.probeCurves {
		rep, err := trivialcheck.ProbeKeyInto(scratch, pc, r0)
		if err != nil {
			return false, err
		}
		rep.FillBytes(buf)
		if r.bloom.Test(buf) {
			return true, nil
		}
	}
	return false, nil
}

func (r *Runner) probeSmall(r0 []byte) bool {
	if r.smallNonce == nil {
		return false
	}
	for _, c := range r.smallCurves {
		if r.smallNonce.Probe(c, r0) {
			return true
		}
	}
	return false
}

type candResult struct {
	resolved bool
	breaks   uint64
	byClass  map[pgstore.BreakClass]uint64
}

func (r *Runner) processCandidate(ctx context.Context, cand candidate) (candResult, error) {
	keyID, r0 := cand.keyID, cand.r
	curve, algo, pubkey, err := r.store.LookupPubkeyByKeyID(ctx, keyID)
	if err != nil {
		return candResult{}, err
	}

	targetSurvives := false
	if cand.target {
		var scratch big.Int
		var buf [bloomKeyWidth]byte
		rep, perr := trivialcheck.ProbeKeyInto(&scratch, curve, r0)
		if perr != nil {
			return candResult{}, perr
		}
		rep.FillBytes(buf[:])
		targetSurvives = r.bloom.Test(buf[:])
	}
	smallSurvives := cand.small && r.smallNonce != nil &&
		r.loadedSmall[int16(curve)] && r.smallNonce.Probe(int16(curve), r0)
	if !targetSurvives && !smallSurvives {
		return candResult{}, nil
	}

	sigs, err := r.store.RefetchTrivialSigsPerSource(ctx, keyID, r0)
	if err != nil {
		return candResult{}, err
	}
	res := candResult{byClass: map[pgstore.BreakClass]uint64{}}
	for _, sig := range sigs {
		normalized, err := r.store.SourceNormalized(ctx, sig.Source)
		if err != nil {
			return candResult{}, err
		}
		if targetSurvives {
			if err := r.resolveTarget(ctx, curve, algo, pubkey, sig.Source, normalized, r0, sig.S, sig.MsgHash, &res); err != nil {
				return candResult{}, err
			}
		}
		if smallSurvives {
			if err := r.resolveSmall(ctx, curve, algo, pubkey, sig.Source, normalized, r0, sig.S, sig.MsgHash, &res); err != nil {
				return candResult{}, err
			}
		}
	}
	return res, nil
}

func (r *Runner) resolveTarget(ctx context.Context, curve v1.Curve, algo v1.Algo, pubkey []byte, source string, normalized bool, r0, sSig, msgHash []byte, res *candResult) error {
	eng, ok := trivialcheck.EngineFor(curve, algo, normalized)
	if !ok {
		return fmt.Errorf("unrecognised curve %d algo %d", curve, algo)
	}
	sig := recover.Sig{
		R:       new(big.Int).SetBytes(r0),
		S:       new(big.Int).SetBytes(sSig),
		MsgHash: new(big.Int).SetBytes(msgHash),
	}
	for _, c := range r.checks {
		priv, ok, err := c.recover(eng, pubkey, sig)
		if err != nil {
			return fmt.Errorf("recover class %d (r=%x): %w", c.class, r0, err)
		}
		if !ok {
			continue
		}
		res.resolved = true
		broke, err := r.store.RecordTrivialBreak(ctx, c.class, curve, algo, pubkey, source, priv,
			[]pgstore.SignatureRef{{R: r0, MsgHash: msgHash}})
		if err != nil {
			return err
		}
		res.byClass[c.class]++
		if broke {
			res.breaks++
		}
	}
	return nil
}

func (r *Runner) resolveSmall(ctx context.Context, curve v1.Curve, algo v1.Algo, pubkey []byte, source string, normalized bool, r0, sSig, msgHash []byte, res *candResult) error {
	k, found, err := r.smallNonce.Confirm(int16(curve), r0)
	if err != nil {
		return fmt.Errorf("small-nonce confirm (curve %d r=%x): %w", curve, r0, err)
	}
	if !found {
		return nil
	}
	res.resolved = true
	res.byClass[pgstore.ClassSmallNonce]++
	broke, err := r.store.RecordSmallNonceBreak(ctx, curve, algo, pubkey, source, int64(k), r0, sSig, msgHash, normalized)
	if err != nil {
		return err
	}
	if broke {
		res.breaks++
	}
	return nil
}

func candidateKey(keyID int64, r []byte) string {
	var hdr [8]byte
	for i := 0; i < 8; i++ {
		hdr[i] = byte(keyID >> (8 * i))
	}
	return string(hdr[:]) + string(r)
}

func (r *Runner) summary() Summary {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := r.sum
	out.ByClass = make(map[pgstore.BreakClass]uint64, len(r.sum.ByClass))
	for cls, n := range r.sum.ByClass {
		out.ByClass[cls] = n
	}
	return out
}
