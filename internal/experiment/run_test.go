package experiment

import (
	"context"
	"testing"

	"bn/internal/outbox"
	"bn/internal/params"
	"bn/internal/pgstore"
	"bn/internal/window"
	v1 "bn/schemas/gen/go/biased_nonces/v1"
)

func testCfg(t *testing.T) *params.Config {
	t.Helper()
	c, err := params.LoadBytes([]byte(`{
	  "curves": { "SECP256K1": {
	    "reduction": "bkz", "reduction_params": {"block_size": 20},
	    "algos": { "ECDSA": {
	      "end": {
	        "zero_prefix": {"bias_loss": 2.0, "min_bias": 5}, "zero_suffix": {"bias_loss": 2.0, "min_bias": 5},
	        "common_prefix": {"bias_loss": 2.0, "min_bias": 5}, "common_suffix": {"bias_loss": 2.0, "min_bias": 5},
	        "zero_prefix_normalized": {"bias_loss": 2.0, "min_bias": 6}, "zero_suffix_normalized": {"bias_loss": 2.0, "min_bias": 6}
	      },
	      "offset": {"step": 8, "zero": {"bias_loss": 4.0, "min_bias": 15}, "common": {"bias_loss": 4.0, "min_bias": 15}}
	    } }
	  } }
	}`))
	if err != nil {
		t.Fatalf("load test config: %v", err)
	}
	return c
}

type enqueued struct {
	pubkey []byte
	source string
	params []outbox.Param
}

type windowEnqueued struct {
	pubkey []byte
	cells  []outbox.Param
	plan   pgstore.WindowPlan
	count  int64
	dryRun bool
}

type fakeStore struct {
	normalized map[string]bool
	keys       []pgstore.KeyTarget
	attempted  func(pubkey []byte, p outbox.Param) bool
	created    string
	jobs       []enqueued
	windowJobs []windowEnqueued
}

func (f *fakeStore) SourceNormalized(_ context.Context, source string) (bool, error) {
	n, ok := f.normalized[source]
	if !ok {
		t := "source not registered: " + source
		return false, &fakeErr{t}
	}
	return n, nil
}

func (f *fakeStore) ListActiveKeys(_ context.Context, _ v1.Curve, _ v1.Algo, _ string, minCount, limit int, pubkeys [][]byte) ([]pgstore.KeyTarget, error) {
	var out []pgstore.KeyTarget
	for _, k := range f.keys {
		if k.SignatureCount < int64(minCount) {
			continue
		}
		if len(pubkeys) > 0 && !containsBytes(pubkeys, k.Pubkey) {
			continue
		}
		out = append(out, k)
		if limit > 0 && len(out) >= limit {
			break
		}
	}
	return out, nil
}

func (f *fakeStore) FilterUnattemptedCells(_ context.Context, pubkey []byte, _ string, ps []outbox.Param) ([]outbox.Param, error) {
	out := make([]outbox.Param, 0, len(ps))
	for _, p := range ps {
		if f.attempted != nil && f.attempted(pubkey, p) {
			continue
		}
		out = append(out, p)
	}
	return out, nil
}

func (f *fakeStore) CreateExperiment(_ context.Context, name string, _ []byte) (string, error) {
	f.created = name
	return "exp-id-1", nil
}

func (f *fakeStore) EnqueueExperimentJob(_ context.Context, _ string, pubkey []byte, _ int64, _ v1.Curve, _ v1.Algo, source string, ps []outbox.Param) (string, []byte, error) {
	f.jobs = append(f.jobs, enqueued{pubkey: pubkey, source: source, params: ps})
	return "job-" + string(pubkey), []byte("job-" + string(pubkey)), nil
}

func (f *fakeStore) EnqueueExperimentWindowJobs(_ context.Context, _ string, pubkey []byte, _ int64, _ v1.Curve, _ v1.Algo, _ string, cells []outbox.Param, count int64, plan pgstore.WindowPlan, dryRun bool) ([][]byte, int, int, error) {
	f.windowJobs = append(f.windowJobs, windowEnqueued{pubkey: pubkey, cells: cells, plan: plan, count: count, dryRun: dryRun})
	if dryRun {
		return nil, len(cells), len(cells) * 2, nil
	}
	payloads := make([][]byte, len(cells))
	for i := range cells {
		payloads[i] = []byte("wjob")
	}
	return payloads, len(cells), len(cells) * 2, nil
}

type fakeErr struct{ s string }

func (e *fakeErr) Error() string { return e.s }

type recordPub struct{ batches [][][]byte }

func (p *recordPub) PublishBatch(_ context.Context, bodies [][]byte) error {
	p.batches = append(p.batches, bodies)
	return nil
}

func containsBytes(set [][]byte, b []byte) bool {
	for _, x := range set {
		if string(x) == string(b) {
			return true
		}
	}
	return false
}

func commonOffsetSpec(biases ...int) Spec {
	return Spec{
		Curve: v1.Curve_CURVE_SECP256K1, Algo: v1.Algo_ALGO_ECDSA, Source: "bitcoin",
		BiasType: params.BiasTypeCommonCode, Position: "offset", Offsets: []int{128},
		Biases: biases, Mode: CountAtBreakover,
	}
}

func TestRunDispatchesPopulation(t *testing.T) {
	store := &fakeStore{
		normalized: map[string]bool{"bitcoin": false},
		keys: []pgstore.KeyTarget{
			{Pubkey: []byte("k1"), KeyID: 1, SignatureCount: 100},
			{Pubkey: []byte("k2"), KeyID: 2, SignatureCount: 100},
		},
	}
	pub := &recordPub{}
	res, err := Run(context.Background(), store, pub, testCfg(t), commonOffsetSpec(12), Options{Name: "probe", SpecJSON: []byte(`{}`)})
	if err != nil {
		t.Fatal(err)
	}
	if res.KeysMatched != 2 || res.JobsEnqueued != 2 || res.CellsDispatched != 2 || res.CellsDeduped != 0 {
		t.Fatalf("res=%+v, want 2 keys / 2 jobs / 2 cells / 0 deduped", res)
	}
	if store.created != "probe" || len(store.jobs) != 2 {
		t.Fatalf("created=%q jobs=%d, want probe/2", store.created, len(store.jobs))
	}
	if len(pub.batches) != 2 {
		t.Fatalf("published %d batches, want 2 (one per key)", len(pub.batches))
	}
}

func TestRunDedupSkipsAttemptedKey(t *testing.T) {
	store := &fakeStore{
		normalized: map[string]bool{"bitcoin": false},
		keys: []pgstore.KeyTarget{
			{Pubkey: []byte("k1"), KeyID: 1, SignatureCount: 100},
			{Pubkey: []byte("k2"), KeyID: 2, SignatureCount: 100},
		},
		attempted: func(pubkey []byte, _ outbox.Param) bool { return string(pubkey) == "k1" },
	}
	res, err := Run(context.Background(), store, &recordPub{}, testCfg(t), commonOffsetSpec(12), Options{Name: "p", SpecJSON: []byte(`{}`)})
	if err != nil {
		t.Fatal(err)
	}
	if res.JobsEnqueued != 1 || res.CellsDeduped != 1 || res.KeysExhausted != 1 {
		t.Fatalf("res=%+v, want 1 job / 1 deduped / 1 exhausted", res)
	}
	if len(store.jobs) != 1 || string(store.jobs[0].pubkey) != "k2" {
		t.Fatalf("only k2 should be enqueued, got %+v", store.jobs)
	}
}

func TestRunPerKeyCountFilter(t *testing.T) {
	store := &fakeStore{
		normalized: map[string]bool{"bitcoin": false},
		keys: []pgstore.KeyTarget{
			{Pubkey: []byte("big"), KeyID: 1, SignatureCount: 100},
			{Pubkey: []byte("small"), KeyID: 2, SignatureCount: 50},
		},
	}
	res, err := Run(context.Background(), store, &recordPub{}, testCfg(t), commonOffsetSpec(8, 12), Options{Name: "p", SpecJSON: []byte(`{}`)})
	if err != nil {
		t.Fatal(err)
	}
	if res.Cells != 2 {
		t.Fatalf("Cells=%d, want 2", res.Cells)
	}
	if res.JobsEnqueued != 2 || res.CellsDispatched != 3 {
		t.Fatalf("res=%+v, want 2 jobs / 3 cells (big:2 + small:1)", res)
	}
	for _, j := range store.jobs {
		if string(j.pubkey) == "small" && len(j.params) != 1 {
			t.Errorf("small key should get 1 cell (count<=50), got %d", len(j.params))
		}
	}
}

func TestRunPooledOffsetAllowed(t *testing.T) {
	store := &fakeStore{
		keys: []pgstore.KeyTarget{{Pubkey: []byte("pk"), KeyID: 1, SignatureCount: 100}},
	}
	spec := commonOffsetSpec(12)
	spec.Source = PooledSource
	if _, err := Run(context.Background(), store, &recordPub{}, testCfg(t), spec, Options{Name: "p", SpecJSON: []byte(`{}`)}); err != nil {
		t.Fatalf("pooled offset should be allowed: %v", err)
	}
}

func TestRunPooledEndRejected(t *testing.T) {
	store := &fakeStore{}
	spec := Spec{
		Curve: v1.Curve_CURVE_SECP256K1, Algo: v1.Algo_ALGO_ECDSA, Source: PooledSource,
		BiasType: params.BiasTypeZeroCode, Position: "prefix",
		Biases: []int{8}, Mode: CountExplicit, Counts: []int{64},
	}
	if _, err := Run(context.Background(), store, &recordPub{}, testCfg(t), spec, Options{Name: "p", SpecJSON: []byte(`{}`)}); err == nil {
		t.Fatal("pooled end-position must be rejected")
	}
}

func TestRunDryRunWritesNothing(t *testing.T) {
	store := &fakeStore{
		normalized: map[string]bool{"bitcoin": false},
		keys: []pgstore.KeyTarget{
			{Pubkey: []byte("k1"), KeyID: 1, SignatureCount: 100},
			{Pubkey: []byte("k2"), KeyID: 2, SignatureCount: 100},
		},
	}
	res, err := Run(context.Background(), store, &recordPub{}, testCfg(t), commonOffsetSpec(12), Options{DryRun: true})
	if err != nil {
		t.Fatal(err)
	}
	if store.created != "" || len(store.jobs) != 0 {
		t.Fatalf("dry run must not write: created=%q jobs=%d", store.created, len(store.jobs))
	}
	if !res.DryRun || res.KeysMatched != 2 || res.JobsEnqueued != 2 || res.CellsDispatched != 2 {
		t.Fatalf("dry-run plan res=%+v, want 2 keys / 2 jobs / 2 cells", res)
	}
	if res.Name == "" {
		t.Error("a name should be generated when none is given")
	}
}

func TestRunWindowModeRoutesToWindowedDispatch(t *testing.T) {
	store := &fakeStore{
		normalized: map[string]bool{"bitcoin": false},
		keys: []pgstore.KeyTarget{
			{Pubkey: []byte("k1"), KeyID: 1, SignatureCount: 100},
			{Pubkey: []byte("k2"), KeyID: 2, SignatureCount: 100},
		},
	}
	pub := &recordPub{}
	res, err := Run(context.Background(), store, pub, testCfg(t), commonOffsetSpec(12),
		Options{Name: "w", SpecJSON: []byte(`{}`), WindowMode: window.Tile})
	if err != nil {
		t.Fatal(err)
	}
	if len(store.jobs) != 0 {
		t.Fatalf("windowed run used the bundled path (%d oldest-N jobs); want the windowed path", len(store.jobs))
	}
	if len(store.windowJobs) != 2 {
		t.Fatalf("windowed dispatches = %d, want 2 (one per key)", len(store.windowJobs))
	}
	if store.windowJobs[0].plan.Mode != window.Tile {
		t.Errorf("windowed dispatch plan = %v, want tile", store.windowJobs[0].plan.Mode)
	}
	if store.windowJobs[0].count != 100 {
		t.Errorf("windowed dispatch count = %d, want the key's signature_count 100", store.windowJobs[0].count)
	}
	if len(pub.batches) != 2 {
		t.Fatalf("windowed run published %d batches, want 2 (one per key)", len(pub.batches))
	}
	if res.WindowsDispatched != 4 || res.JobsEnqueued != 2 {
		t.Fatalf("res=%+v, want 4 windows / 2 jobs", res)
	}
}

func TestRunWindowModeNoneKeepsBundled(t *testing.T) {
	store := &fakeStore{
		normalized: map[string]bool{"bitcoin": false},
		keys:       []pgstore.KeyTarget{{Pubkey: []byte("k1"), KeyID: 1, SignatureCount: 100}},
	}
	res, err := Run(context.Background(), store, &recordPub{}, testCfg(t), commonOffsetSpec(12),
		Options{SpecJSON: []byte(`{}`), WindowMode: window.None})
	if err != nil {
		t.Fatal(err)
	}
	if len(store.jobs) != 1 || len(store.windowJobs) != 0 || res.WindowsDispatched != 0 {
		t.Fatalf("none mode = %d bundled / %d windowed / %d windows, want 1/0/0",
			len(store.jobs), len(store.windowJobs), res.WindowsDispatched)
	}
}

func TestRunWindowModeStepRequiresStride(t *testing.T) {
	store := &fakeStore{
		normalized: map[string]bool{"bitcoin": false},
		keys:       []pgstore.KeyTarget{{Pubkey: []byte("k1"), KeyID: 1, SignatureCount: 100}},
	}
	_, err := Run(context.Background(), store, &recordPub{}, testCfg(t), commonOffsetSpec(12),
		Options{SpecJSON: []byte(`{}`), WindowMode: window.Step})
	if err == nil {
		t.Fatal("--window-mode step without --stride should fail loud")
	}
	if len(store.windowJobs) != 0 || len(store.jobs) != 0 {
		t.Fatalf("dispatched despite invalid traversal: %d windowed / %d bundled", len(store.windowJobs), len(store.jobs))
	}
}

func TestRunWindowModeReattacksAttemptedCell(t *testing.T) {
	store := &fakeStore{
		normalized: map[string]bool{"bitcoin": false},
		keys:       []pgstore.KeyTarget{{Pubkey: []byte("k1"), KeyID: 1, SignatureCount: 100}},
		attempted:  func([]byte, outbox.Param) bool { return true },
	}
	res, err := Run(context.Background(), store, &recordPub{}, testCfg(t), commonOffsetSpec(12),
		Options{SpecJSON: []byte(`{}`), WindowMode: window.Slide})
	if err != nil {
		t.Fatal(err)
	}
	if len(store.windowJobs) != 1 {
		t.Fatalf("windowed re-attack skipped the attempted cell (%d windowed dispatches); want 1", len(store.windowJobs))
	}
	if res.CellsDeduped != 0 || res.KeysExhausted != 0 {
		t.Fatalf("res=%+v, want 0 deduped / 0 exhausted (windowed re-attacks, no dedup)", res)
	}
}
