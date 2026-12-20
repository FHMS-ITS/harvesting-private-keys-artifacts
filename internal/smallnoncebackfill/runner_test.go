package smallnoncebackfill_test

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"

	"bn/internal/smallnoncebackfill"
	v1 "bn/schemas/gen/go/biased_nonces/v1"
)

var errFakeLookup = errors.New("fake lookup error")

type fakeFilters struct {
	curves  []int16
	hit     map[string]int16
	confirm map[string]struct {
		k     uint64
		found bool
	}
	confirmCalls int32
}

func (f *fakeFilters) Curves() []int16              { return f.curves }
func (f *fakeFilters) Probe(c int16, r []byte) bool { return f.hit[string(r)] == c }
func (f *fakeFilters) Confirm(c int16, r []byte) (uint64, bool, error) {
	atomic.AddInt32(&f.confirmCalls, 1)
	res := f.confirm[string(r)]
	return res.k, res.found, nil
}

type fakeKey struct {
	curve  v1.Curve
	algo   v1.Algo
	pubkey []byte
}
type fakeSig struct {
	s, h   []byte
	source string
}
type recordCall struct {
	curve      v1.Curve
	pubkey     []byte
	source     string
	k          int64
	r          []byte
	normalized bool
}

type fakeStore struct {
	present []int16
	parts   []string
	rows    map[string][]struct {
		keyID int64
		r     string
	}
	keys map[int64]fakeKey
	sigs map[string]fakeSig
	norm map[string]bool

	lookupErr error

	mu            sync.Mutex
	records       []recordCall
	brokenPubkeys map[string]bool
}

func (s *fakeStore) DistinctCorpusCurves(context.Context) ([]int16, error) { return s.present, nil }
func (s *fakeStore) SignaturePartitions(context.Context) ([]string, error) { return s.parts, nil }
func (s *fakeStore) StreamPartition(_ context.Context, p string, fn func(int64, []byte) error) error {
	for _, row := range s.rows[p] {
		if err := fn(row.keyID, []byte(row.r)); err != nil {
			return err
		}
	}
	return nil
}
func (s *fakeStore) LookupPubkeyByKeyID(_ context.Context, keyID int64) (v1.Curve, v1.Algo, []byte, error) {
	if s.lookupErr != nil {
		return 0, 0, nil, s.lookupErr
	}
	k := s.keys[keyID]
	return k.curve, k.algo, k.pubkey, nil
}
func (s *fakeStore) RefetchSmallNonceSig(_ context.Context, keyID int64, r []byte) ([]byte, []byte, string, error) {
	sig := s.sigs[key(keyID, r)]
	return sig.s, sig.h, sig.source, nil
}
func (s *fakeStore) SourceNormalized(_ context.Context, source string) (bool, error) {
	return s.norm[source], nil
}
func (s *fakeStore) RecordSmallNonceBreak(_ context.Context, curve v1.Curve, algo v1.Algo, pubkey []byte, source string, k int64, r, sSig, msgHash []byte, normalized bool) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.records = append(s.records, recordCall{curve, pubkey, source, k, r, normalized})
	if s.brokenPubkeys == nil {
		s.brokenPubkeys = map[string]bool{}
	}
	broke := !s.brokenPubkeys[string(pubkey)]
	s.brokenPubkeys[string(pubkey)] = true
	return broke, nil
}

func key(keyID int64, r []byte) string { return string(rune(keyID)) + ":" + string(r) }

func run(t *testing.T, st *fakeStore, ft *fakeFilters, conc int) []smallnoncebackfill.CurveSummary {
	t.Helper()
	r := smallnoncebackfill.NewRunner(st, ft, smallnoncebackfill.Config{
		Concurrency: conc, FP: 1e-6, HighFactor: 4,
	})
	out, err := r.Run(context.Background())
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	return out
}

func summaryFor(sums []smallnoncebackfill.CurveSummary, curve int16) smallnoncebackfill.CurveSummary {
	for _, s := range sums {
		if s.Curve == curve {
			return s
		}
	}
	return smallnoncebackfill.CurveSummary{}
}

const secp = int16(v1.Curve_CURVE_SECP256K1)
const ed = int16(v1.Curve_CURVE_EDWARDS25519)

func TestRunnerBreaksGenuineSmallNonce(t *testing.T) {
	st := &fakeStore{
		present: []int16{secp}, parts: []string{"p0"},
		rows: map[string][]struct {
			keyID int64
			r     string
		}{"p0": {{10, "rA"}}},
		keys: map[int64]fakeKey{10: {v1.Curve_CURVE_SECP256K1, v1.Algo_ALGO_ECDSA, []byte("pub10")}},
		sigs: map[string]fakeSig{key(10, []byte("rA")): {[]byte("s"), []byte("h"), "bitcoin"}},
		norm: map[string]bool{"bitcoin": false},
	}
	ft := &fakeFilters{curves: []int16{secp}, hit: map[string]int16{"rA": secp},
		confirm: map[string]struct {
			k     uint64
			found bool
		}{"rA": {5, true}}}

	sums := run(t, st, ft, 1)

	if len(st.records) != 1 {
		t.Fatalf("RecordSmallNonceBreak called %d times, want 1", len(st.records))
	}
	got := st.records[0]
	if got.curve != v1.Curve_CURVE_SECP256K1 || string(got.pubkey) != "pub10" || got.source != "bitcoin" ||
		got.k != 5 || string(got.r) != "rA" || got.normalized {
		t.Errorf("record = %+v, want curve=secp256k1 pub=pub10 src=bitcoin k=5 r=rA normalized=false", got)
	}
	sk := summaryFor(sums, secp)
	if sk.Probes != 1 || sk.Hits != 1 || sk.Confirmed != 1 || sk.Breaks != 1 {
		t.Errorf("summary = %+v, want probes=1 hits=1 confirmed=1 breaks=1", sk)
	}
}

func TestRunnerFalsePositiveNoBreak(t *testing.T) {
	st := &fakeStore{
		present: []int16{secp}, parts: []string{"p0"},
		rows: map[string][]struct {
			keyID int64
			r     string
		}{"p0": {{10, "rFP"}}},
		keys: map[int64]fakeKey{10: {v1.Curve_CURVE_SECP256K1, v1.Algo_ALGO_ECDSA, []byte("pub10")}},
	}
	ft := &fakeFilters{curves: []int16{secp}, hit: map[string]int16{"rFP": secp},
		confirm: map[string]struct {
			k     uint64
			found bool
		}{"rFP": {0, false}}}

	sums := run(t, st, ft, 1)

	if len(st.records) != 0 {
		t.Fatalf("RecordSmallNonceBreak called %d times on a false positive, want 0", len(st.records))
	}
	sk := summaryFor(sums, secp)
	if sk.Hits != 1 || sk.Breaks != 0 || sk.ObservedFP != 1.0 {
		t.Errorf("summary = %+v, want hits=1 breaks=0 observedFP=1.0", sk)
	}
}

func TestRunnerDedupsReusedNonce(t *testing.T) {
	var rows []struct {
		keyID int64
		r     string
	}
	for i := 0; i < 5; i++ {
		rows = append(rows, struct {
			keyID int64
			r     string
		}{10, "rDup"})
	}
	st := &fakeStore{
		present: []int16{secp}, parts: []string{"p0"},
		rows: map[string][]struct {
			keyID int64
			r     string
		}{"p0": rows},
		keys: map[int64]fakeKey{10: {v1.Curve_CURVE_SECP256K1, v1.Algo_ALGO_ECDSA, []byte("pub10")}},
		sigs: map[string]fakeSig{key(10, []byte("rDup")): {[]byte("s"), []byte("h"), "bitcoin"}},
		norm: map[string]bool{"bitcoin": false},
	}
	ft := &fakeFilters{curves: []int16{secp}, hit: map[string]int16{"rDup": secp},
		confirm: map[string]struct {
			k     uint64
			found bool
		}{"rDup": {7, true}}}

	sums := run(t, st, ft, 1)

	if len(st.records) != 1 {
		t.Errorf("RecordSmallNonceBreak called %d times for a reused nonce, want 1 (per-key dedup)", len(st.records))
	}
	if n := atomic.LoadInt32(&ft.confirmCalls); n != 1 {
		t.Errorf("Confirm called %d times for a reused r, want 1 (confirmed-hit cache)", n)
	}
	sk := summaryFor(sums, secp)
	if sk.Probes != 5 || sk.Hits != 5 || sk.Confirmed != 5 || sk.Breaks != 1 {
		t.Errorf("summary = %+v, want probes=5 hits=5 confirmed=5 breaks=1", sk)
	}
	if sk.ObservedFP != 0 || sk.High {
		t.Errorf("summary = %+v, want observedFP=0 High=false for a reused genuine nonce", sk)
	}
}

func TestRunnerCachesConfirmAcrossKeys(t *testing.T) {
	st := &fakeStore{
		present: []int16{secp}, parts: []string{"p0"},
		rows: map[string][]struct {
			keyID int64
			r     string
		}{"p0": {{10, "rShared"}, {20, "rShared"}}},
		keys: map[int64]fakeKey{
			10: {v1.Curve_CURVE_SECP256K1, v1.Algo_ALGO_ECDSA, []byte("pub10")},
			20: {v1.Curve_CURVE_SECP256K1, v1.Algo_ALGO_ECDSA, []byte("pub20")},
		},
		sigs: map[string]fakeSig{
			key(10, []byte("rShared")): {[]byte("s"), []byte("h"), "bitcoin"},
			key(20, []byte("rShared")): {[]byte("s"), []byte("h"), "bitcoin"},
		},
		norm: map[string]bool{"bitcoin": false},
	}
	ft := &fakeFilters{curves: []int16{secp}, hit: map[string]int16{"rShared": secp},
		confirm: map[string]struct {
			k     uint64
			found bool
		}{"rShared": {9, true}}}

	sums := run(t, st, ft, 1)

	if n := atomic.LoadInt32(&ft.confirmCalls); n != 1 {
		t.Errorf("Confirm called %d times for one r across two keys, want 1 (cache, not dedup)", n)
	}
	if len(st.records) != 2 {
		t.Errorf("RecordSmallNonceBreak called %d times, want 2 (both distinct keys break)", len(st.records))
	}
	sk := summaryFor(sums, secp)
	if sk.Hits != 2 || sk.Confirmed != 2 || sk.Breaks != 2 || sk.ObservedFP != 0 {
		t.Errorf("summary = %+v, want hits=2 confirmed=2 breaks=2 observedFP=0", sk)
	}
}

func TestRunnerConcurrentPartitions(t *testing.T) {
	const nParts = 12
	parts := make([]string, nParts)
	rows := map[string][]struct {
		keyID int64
		r     string
	}{}
	keys := map[int64]fakeKey{}
	sigs := map[string]fakeSig{}
	confirm := map[string]struct {
		k     uint64
		found bool
	}{}
	hitmap := map[string]int16{}
	for p := 0; p < nParts; p++ {
		name := fmt.Sprintf("p%d", p)
		parts[p] = name
		keyID := int64(1000 + p)
		r := fmt.Sprintf("r%d", p)
		rows[name] = []struct {
			keyID int64
			r     string
		}{{keyID, r}}
		keys[keyID] = fakeKey{v1.Curve_CURVE_SECP256K1, v1.Algo_ALGO_ECDSA, []byte(fmt.Sprintf("pub%d", keyID))}
		sigs[key(keyID, []byte(r))] = fakeSig{[]byte("s"), []byte("h"), "bitcoin"}
		confirm[r] = struct {
			k     uint64
			found bool
		}{uint64(p + 1), true}
		hitmap[r] = secp
	}
	st := &fakeStore{present: []int16{secp}, parts: parts, rows: rows, keys: keys, sigs: sigs,
		norm: map[string]bool{"bitcoin": false}}
	ft := &fakeFilters{curves: []int16{secp}, hit: hitmap, confirm: confirm}

	sums := run(t, st, ft, 4)

	if len(st.records) != nParts {
		t.Errorf("records = %d, want %d (one break per partition/key)", len(st.records), nParts)
	}
	sk := summaryFor(sums, secp)
	if sk.Probes != nParts || sk.Hits != nParts || sk.Breaks != nParts {
		t.Errorf("summary = %+v, want probes=hits=breaks=%d", sk, nParts)
	}
}

func TestRunnerPropagatesStoreError(t *testing.T) {
	parts := make([]string, 8)
	rows := map[string][]struct {
		keyID int64
		r     string
	}{}
	keys := map[int64]fakeKey{}
	for p := 0; p < 8; p++ {
		name := fmt.Sprintf("p%d", p)
		parts[p] = name
		keyID := int64(2000 + p)
		rows[name] = []struct {
			keyID int64
			r     string
		}{{keyID, "rHit"}}
		keys[keyID] = fakeKey{v1.Curve_CURVE_SECP256K1, v1.Algo_ALGO_ECDSA, []byte("pub")}
	}
	st := &fakeStore{present: []int16{secp}, parts: parts, rows: rows, keys: keys,
		lookupErr: errFakeLookup}
	ft := &fakeFilters{curves: []int16{secp}, hit: map[string]int16{"rHit": secp}}

	r := smallnoncebackfill.NewRunner(st, ft, smallnoncebackfill.Config{Concurrency: 4, FP: 1e-6, HighFactor: 4})
	if _, err := r.Run(context.Background()); err == nil {
		t.Fatal("Run returned nil despite a mid-run store lookup error")
	}
}

func TestRunnerCrossCurveHitDiscarded(t *testing.T) {
	st := &fakeStore{
		present: []int16{secp}, parts: []string{"p0"},
		rows: map[string][]struct {
			keyID int64
			r     string
		}{"p0": {{10, "rX"}}},
		keys: map[int64]fakeKey{10: {v1.Curve_CURVE_SECP256K1, v1.Algo_ALGO_ECDSA, []byte("pub10")}},
	}
	ft := &fakeFilters{curves: []int16{secp, ed}, hit: map[string]int16{"rX": ed}}

	sums := run(t, st, ft, 1)

	if len(st.records) != 0 {
		t.Fatalf("cross-curve hit produced %d records, want 0", len(st.records))
	}
	if h := summaryFor(sums, ed).Hits; h != 1 {
		t.Errorf("ed25519 hits = %d, want 1 (the cross-curve FP)", h)
	}
	if h := summaryFor(sums, secp).Hits; h != 0 {
		t.Errorf("secp256k1 hits = %d, want 0", h)
	}
}

func TestRunnerCoverageGateFailsLoud(t *testing.T) {
	st := &fakeStore{present: []int16{secp, ed}, parts: []string{"p0"}}
	ft := &fakeFilters{curves: []int16{secp}}
	r := smallnoncebackfill.NewRunner(st, ft, smallnoncebackfill.Config{Concurrency: 2, FP: 1e-6, HighFactor: 4})
	if _, err := r.Run(context.Background()); err == nil {
		t.Fatal("Run did not fail loud on a present capable curve with no loaded filter")
	}
}
