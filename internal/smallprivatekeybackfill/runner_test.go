package smallprivatekeybackfill

import (
	"context"
	"errors"
	"testing"

	v1 "bn/schemas/gen/go/biased_nonces/v1"
)

type fakePubkey struct {
	keyID  int64
	curve  v1.Curve
	algo   v1.Algo
	pubkey []byte
}

type recordResult struct {
	broke    bool
	nSources int
}

type fakeStore struct {
	present []int16
	relpg   int64
	rowsOut []fakePubkey
	records map[string]recordResult
	calls   []string
}

func (f *fakeStore) DistinctCorpusCurves(context.Context) ([]int16, error) { return f.present, nil }
func (f *fakeStore) PubkeyRelPages(context.Context) (int64, error)         { return f.relpg, nil }
func (f *fakeStore) StreamPubkeyCtidRange(_ context.Context, _, _ int64, fn func(int64, v1.Curve, v1.Algo, []byte) error) error {
	for _, r := range f.rowsOut {
		if err := fn(r.keyID, r.curve, r.algo, r.pubkey); err != nil {
			return err
		}
	}
	return nil
}
func (f *fakeStore) RecordSmallPrivatekeyBreak(_ context.Context, _ v1.Curve, _ v1.Algo, pubkey []byte, _ uint64) (bool, int, error) {
	f.calls = append(f.calls, string(pubkey))
	if r, ok := f.records[string(pubkey)]; ok {
		return r.broke, r.nSources, nil
	}
	return true, 1, nil
}

type key2 struct {
	curve int16
	probe string
}

type fakeFilters struct {
	curves  []int16
	hits    map[key2]bool
	confirm map[key2]uint64
}

func (f *fakeFilters) Curves() []int16 { return f.curves }
func (f *fakeFilters) Probe(curve int16, probeKey []byte) bool {
	return f.hits[key2{curve, string(probeKey)}]
}
func (f *fakeFilters) Confirm(curve int16, probeKey []byte) (uint64, bool, error) {
	k, ok := f.confirm[key2{curve, string(probeKey)}]
	return k, ok, nil
}

func idProbeKey(_ v1.Curve, _ v1.Algo, pubkey []byte) ([]byte, error) {
	if string(pubkey) == "BAD" {
		return nil, errors.New("malformed pubkey")
	}
	return pubkey, nil
}

const k1 = int16(v1.Curve_CURVE_SECP256K1)

func TestRunnerScanTalliesAndRecords(t *testing.T) {
	store := &fakeStore{
		present: []int16{k1},
		relpg:   1,
		rowsOut: []fakePubkey{
			{1, v1.Curve_CURVE_SECP256K1, v1.Algo_ALGO_ECDSA, []byte("pk1")},
			{2, v1.Curve_CURVE_SECP256K1, v1.Algo_ALGO_ECDSA, []byte("pk2")},
			{3, v1.Curve_CURVE_SECP256K1, v1.Algo_ALGO_ECDSA, []byte("pk3")},
			{4, v1.Curve_CURVE_SECP256K1, v1.Algo_ALGO_ECDSA, []byte("BAD")},
			{5, v1.Curve_CURVE_SECP256K1, v1.Algo_ALGO_ECDSA, []byte("pk5")},
		},
		records: map[string]recordResult{
			"pk5": {broke: false, nSources: 0},
		},
	}
	filt := &fakeFilters{
		curves:  []int16{k1},
		hits:    map[key2]bool{{k1, "pk1"}: true, {k1, "pk2"}: true, {k1, "pk5"}: true},
		confirm: map[key2]uint64{{k1, "pk1"}: 7, {k1, "pk5"}: 9},
	}
	r := NewRunner(store, filt, Config{Concurrency: 1, FP: 1e-6, HighFactor: 4, ProbeKey: idProbeKey})
	sum, err := r.Run(context.Background())
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if len(sum.Curves) != 1 {
		t.Fatalf("summary curves = %d, want 1", len(sum.Curves))
	}
	cs := sum.Curves[0]
	if cs.Probes != 5 || cs.Hits != 3 || cs.Confirmed != 2 || cs.Breaks != 1 {
		t.Errorf("stats = probes %d hits %d confirmed %d breaks %d, want 5/3/2/1", cs.Probes, cs.Hits, cs.Confirmed, cs.Breaks)
	}
	if sum.Malformed != 1 {
		t.Errorf("malformed = %d, want 1", sum.Malformed)
	}
	if sum.Orphans != 1 {
		t.Errorf("orphans = %d, want 1", sum.Orphans)
	}
	if len(store.calls) != 2 || !contains(store.calls, "pk1") || !contains(store.calls, "pk5") || contains(store.calls, "pk2") {
		t.Errorf("record calls = %v, want exactly {pk1, pk5}", store.calls)
	}
}

func TestRunnerCoverageGateFailsLoud(t *testing.T) {
	ed := int16(v1.Curve_CURVE_EDWARDS25519)
	store := &fakeStore{present: []int16{k1, ed}, relpg: 1}
	filt := &fakeFilters{curves: []int16{k1}}
	r := NewRunner(store, filt, Config{Concurrency: 1, FP: 1e-6, HighFactor: 4, ProbeKey: idProbeKey})
	if _, err := r.Run(context.Background()); err == nil {
		t.Fatalf("Run with a missing Bloom-capable filter = nil error, want fail-loud")
	}
}

func TestRunnerProbesOwnCurveOnly(t *testing.T) {
	ed := int16(v1.Curve_CURVE_EDWARDS25519)
	store := &fakeStore{
		present: []int16{k1, ed},
		relpg:   1,
		rowsOut: []fakePubkey{{1, v1.Curve_CURVE_EDWARDS25519, v1.Algo_ALGO_EDDSA, []byte("pkE")}},
	}
	filt := &fakeFilters{
		curves:  []int16{k1, ed},
		hits:    map[key2]bool{{k1, "pkE"}: true},
		confirm: map[key2]uint64{{k1, "pkE"}: 5},
	}
	r := NewRunner(store, filt, Config{Concurrency: 1, FP: 1e-6, HighFactor: 4, ProbeKey: idProbeKey})
	sum, err := r.Run(context.Background())
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if len(store.calls) != 0 {
		t.Errorf("record called %v, want none (own-curve ed25519 filter misses)", store.calls)
	}
	for _, cs := range sum.Curves {
		if cs.Hits != 0 {
			t.Errorf("curve %d hits = %d, want 0 (own-curve probe only)", cs.Curve, cs.Hits)
		}
	}
}

func contains(ss []string, want string) bool {
	for _, s := range ss {
		if s == want {
			return true
		}
	}
	return false
}
