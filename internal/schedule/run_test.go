package schedule

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"bn/internal/outbox"
	"bn/internal/pgstore"
	v1 "bn/schemas/gen/go/biased_nonces/v1"
)

type fakeStore struct {
	keys       []pgstore.KeyTarget
	chunks     map[int64][]pgstore.DispatchJob
	cells      map[int64]int
	overlaps   map[int64]int
	cursor     int64
	buildErrOn int64
	staleOn    int64
	badSource  string

	buildErrOnEndSeq int64

	blockKey int64
	signalCh chan struct{}

	cancelOnKey int64
	cancel      context.CancelFunc

	startN    int
	startGate chan struct{}

	mu              sync.Mutex
	startCount      int
	advanced        []int64
	fetchBatchSizes []int
	buildCalls      int
	estimateCalls   int
	estimateAfter   int64
	estimateErr     error
	axisNorm        *bool
	axisNormCalls   int
	chunkNorms      []*bool
}

func (f *fakeStore) SourceExists(_ context.Context, source string) (bool, error) {
	return source != f.badSource, nil
}

func (f *fakeStore) AxisNormalized(_ context.Context, _ string) (*bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.axisNormCalls++
	return f.axisNorm, nil
}

func (f *fakeStore) EstimateBackfillKeys(_ context.Context, _ v1.Curve, _ v1.Algo, _ string, after int64, _ [][]byte) (int64, error) {
	f.mu.Lock()
	f.estimateCalls++
	f.estimateAfter = after
	err := f.estimateErr
	f.mu.Unlock()
	if err != nil {
		return 0, err
	}
	var n int64
	for _, k := range f.keys {
		if k.KeyID > after {
			n++
		}
	}
	return n, nil
}

func (f *fakeStore) ListBackfillKeys(_ context.Context, _ v1.Curve, _ v1.Algo, _ string, after int64, limit int, _ [][]byte) ([]pgstore.KeyTarget, error) {
	var out []pgstore.KeyTarget
	for _, k := range f.keys {
		if k.KeyID <= after {
			continue
		}
		out = append(out, k)
		if limit > 0 && len(out) == limit {
			break
		}
	}
	return out, nil
}

func (f *fakeStore) ScheduleKeyChunks(_ context.Context, kt pgstore.KeyTarget, _ v1.Curve, _ v1.Algo, _ string, axisNormalized *bool) ([]pgstore.DispatchJob, int, int, error) {
	f.mu.Lock()
	f.chunkNorms = append(f.chunkNorms, axisNormalized)
	f.mu.Unlock()
	src := f.chunks[kt.KeyID]
	jobs := make([]pgstore.DispatchJob, len(src))
	for i := range src {
		jobs[i] = src[i]
		jobs[i].KeyID = kt.KeyID
	}
	return jobs, f.cells[kt.KeyID], f.overlaps[kt.KeyID], nil
}

func (f *fakeStore) FetchOutboxJobSignatures(_ context.Context, jobs []pgstore.DrainedJob, _ []int) ([]pgstore.OutboxJobSigs, error) {
	f.mu.Lock()
	f.fetchBatchSizes = append(f.fetchBatchSizes, len(jobs))
	f.mu.Unlock()
	return make([]pgstore.OutboxJobSigs, len(jobs)), nil
}

func (f *fakeStore) fetchBatchSizesSnapshot() []int {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]int, len(f.fetchBatchSizes))
	copy(out, f.fetchBatchSizes)
	return out
}

func (f *fakeStore) BuildDispatchWindowJob(job pgstore.DispatchJob, _ []pgstore.SeqSigRow) (*v1.AttackJob, int, string, error) {
	keyID := job.KeyID
	f.mu.Lock()
	f.buildCalls++
	f.mu.Unlock()
	if f.cancelOnKey != 0 && keyID == f.cancelOnKey && f.cancel != nil {
		f.cancel()
	}
	if f.startN > 0 {
		f.mu.Lock()
		f.startCount++
		if f.startCount == f.startN {
			close(f.startGate)
		}
		f.mu.Unlock()
		<-f.startGate
	}
	if f.blockKey != 0 && keyID == f.blockKey {
		<-f.signalCh
		return nil, 0, "", fmt.Errorf("gated build failure key %d", keyID)
	}
	if f.buildErrOn != 0 && keyID == f.buildErrOn {
		return nil, 0, "", fmt.Errorf("build boom key %d", keyID)
	}
	total := 0
	for _, c := range job.Cells {
		for _, es := range c.EndSeqs {
			if f.buildErrOnEndSeq != 0 && es == f.buildErrOnEndSeq {
				return nil, 0, "", fmt.Errorf("build boom key %d endseq %d", keyID, es)
			}
		}
		total += len(c.EndSeqs)
	}
	if f.staleOn != 0 && keyID == f.staleOn {
		return nil, 1, "", nil
	}
	return &v1.AttackJob{JobId: []byte(fmt.Sprintf("job-%d-%d", keyID, total))}, 0, "", nil
}

func (f *fakeStore) ScheduleCursor(_ context.Context, _ v1.Curve, _ v1.Algo, _ string) (int64, error) {
	return f.cursor, nil
}

func (f *fakeStore) AdvanceScheduleCursorAndCoverage(_ context.Context, _ v1.Curve, _ v1.Algo, _ string, keyID int64) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.advanced = append(f.advanced, keyID)
	return nil
}

type fakePub struct {
	mu         sync.Mutex
	payloads   [][]byte
	batchSizes []int
	signalOn   string
	signalCh   chan struct{}
	signaled   bool
	batchErrOn string
}

func (p *fakePub) PublishBatch(_ context.Context, envelopes [][]byte) error {
	var jobIDs [][]byte
	for _, env := range envelopes {
		var b v1.AttackJobBatch
		if err := proto.Unmarshal(env, &b); err != nil {
			return fmt.Errorf("fakePub: decode AttackJobBatch: %w", err)
		}
		for _, j := range b.Jobs {
			jobIDs = append(jobIDs, j.JobId)
		}
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.batchErrOn != "" {
		for _, id := range jobIDs {
			if bytes.Contains(id, []byte(p.batchErrOn)) {
				return fmt.Errorf("publish batch boom on %q", p.batchErrOn)
			}
		}
	}
	p.batchSizes = append(p.batchSizes, len(jobIDs))
	for _, id := range jobIDs {
		p.payloads = append(p.payloads, id)
		if p.signalOn != "" && !p.signaled && bytes.Contains(id, []byte(p.signalOn)) {
			p.signaled = true
			close(p.signalCh)
		}
	}
	return nil
}

func (p *fakePub) snapshot() [][]byte {
	p.mu.Lock()
	defer p.mu.Unlock()
	out := make([][]byte, len(p.payloads))
	copy(out, p.payloads)
	return out
}

func (p *fakePub) batchSizesSnapshot() []int {
	p.mu.Lock()
	defer p.mu.Unlock()
	out := make([]int, len(p.batchSizes))
	copy(out, p.batchSizes)
	return out
}

func jobOf(endSeqs ...int64) pgstore.DispatchJob {
	return pgstore.DispatchJob{
		Cells:        []pgstore.DispatchCell{{Param: outbox.Param{SignatureCount: 4}, EndSeqs: endSeqs, N: 4}},
		UnionEndSeqs: endSeqs,
		MaxN:         4,
	}
}

func baseOpts() Options {
	return Options{
		Curve: v1.Curve_CURVE_SECP256K1, Algo: v1.Algo_ALGO_ECDSA, Source: "bitcoin",
		JobsPerMessage: 32, BatchBudgetUs: 120_000_000,
	}
}

func TestRunFlushesCursorPerPage(t *testing.T) {
	store := &fakeStore{
		keys: []pgstore.KeyTarget{{KeyID: 10}, {KeyID: 20}, {KeyID: 30}},
		chunks: map[int64][]pgstore.DispatchJob{
			10: {jobOf(1)}, 20: {jobOf(2)}, 30: {jobOf(3)},
		},
		cells: map[int64]int{10: 1, 20: 1, 30: 1},
	}
	pub := &fakePub{}
	res, err := Run(context.Background(), store, []Publisher{pub}, baseOpts())
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if got := store.advanced; len(got) != 1 || got[0] != 30 {
		t.Fatalf("cursor advances = %v, want [30] (one flush per page, at the last key)", got)
	}
	if len(pub.payloads) != 3 {
		t.Fatalf("published %d jobs, want 3", len(pub.payloads))
	}
	if res.KeysScanned != 3 || res.JobsPublished != 3 || res.CellsScheduled != 3 || res.LastCursor != 30 {
		t.Fatalf("result = %+v, want 3 keys/3 jobs/3 cells, LastCursor 30", res)
	}
}

func TestRunFlushesCursorEachPage(t *testing.T) {
	store := &fakeStore{
		keys: []pgstore.KeyTarget{{KeyID: 10}, {KeyID: 20}, {KeyID: 30}},
		chunks: map[int64][]pgstore.DispatchJob{
			10: {jobOf(1)}, 20: {jobOf(2)}, 30: {jobOf(3)},
		},
		cells: map[int64]int{10: 1, 20: 1, 30: 1},
	}
	opts := baseOpts()
	opts.pageSize = 2
	res, err := Run(context.Background(), store, []Publisher{&fakePub{}}, opts)
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if got := store.advanced; len(got) != 2 || got[0] != 20 || got[1] != 30 {
		t.Fatalf("cursor advances = %v, want [20 30] (one flush per 2-key page)", got)
	}
	if res.KeysScanned != 3 || res.LastCursor != 30 {
		t.Fatalf("result = %+v, want 3 keys scanned, LastCursor 30", res)
	}
}

func TestRunResolvesAxisNormalizedOnce(t *testing.T) {
	norm := true
	store := &fakeStore{
		keys:     []pgstore.KeyTarget{{KeyID: 10}, {KeyID: 20}, {KeyID: 30}},
		chunks:   map[int64][]pgstore.DispatchJob{10: {jobOf(1)}, 20: {jobOf(2)}, 30: {jobOf(3)}},
		cells:    map[int64]int{10: 1, 20: 1, 30: 1},
		axisNorm: &norm,
	}
	if _, err := Run(context.Background(), store, []Publisher{&fakePub{}}, baseOpts()); err != nil {
		t.Fatalf("Run: %v", err)
	}
	if store.axisNormCalls != 1 {
		t.Fatalf("AxisNormalized called %d times, want 1 (resolved once, not per key)", store.axisNormCalls)
	}
	if len(store.chunkNorms) != 3 {
		t.Fatalf("ScheduleKeyChunks called %d times, want 3", len(store.chunkNorms))
	}
	for i, got := range store.chunkNorms {
		if got != &norm {
			t.Fatalf("key %d got axisNormalized %v, want the once-resolved pointer threaded unchanged", i, got)
		}
	}
}

func TestRunRejectsUnknownSource(t *testing.T) {
	store := &fakeStore{
		keys:      []pgstore.KeyTarget{{KeyID: 10}},
		badSource: "bitcon",
	}
	opts := baseOpts()
	opts.Source = "bitcon"
	_, err := Run(context.Background(), store, []Publisher{&fakePub{}}, opts)
	if err == nil {
		t.Fatal("Run with an unregistered --source returned nil; want a loud error")
	}
	if len(store.advanced) != 0 {
		t.Fatalf("unknown-source run advanced the cursor %v; want no work done", store.advanced)
	}
}

func TestRunDryRunPublishesNothing(t *testing.T) {
	store := &fakeStore{
		keys:   []pgstore.KeyTarget{{KeyID: 10}, {KeyID: 20}},
		chunks: map[int64][]pgstore.DispatchJob{10: {jobOf(1, 2)}, 20: {jobOf(3)}},
		cells:  map[int64]int{10: 1, 20: 1},
	}
	pub := &fakePub{}
	opts := baseOpts()
	opts.DryRun = true
	res, err := Run(context.Background(), store, []Publisher{pub}, opts)
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if len(pub.payloads) != 0 {
		t.Fatalf("dry run published %d jobs, want 0", len(pub.payloads))
	}
	if len(store.advanced) != 0 {
		t.Fatalf("dry run advanced the cursor %v, want none", store.advanced)
	}
	if store.buildCalls != 0 {
		t.Fatalf("dry run built %d payloads, want 0 (no pool fetch on dry run)", store.buildCalls)
	}
	if res.JobsPublished != 2 || res.WindowsScheduled != 3 || res.LastCursor != res.StartCursor {
		t.Fatalf("dry-run result = %+v, want 2 jobs / 3 windows / cursor unchanged", res)
	}
}

func TestRunLoudNoOpWhenFullyScheduled(t *testing.T) {
	store := &fakeStore{
		keys:   []pgstore.KeyTarget{{KeyID: 10}, {KeyID: 20}},
		cursor: 20,
	}
	pub := &fakePub{}
	res, err := Run(context.Background(), store, []Publisher{pub}, baseOpts())
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if !res.FullyScheduled {
		t.Fatalf("result = %+v, want FullyScheduled=true (cursor past all keys)", res)
	}
	if res.KeysScanned != 0 || len(pub.payloads) != 0 || len(store.advanced) != 0 {
		t.Fatalf("fully-scheduled re-run did work: scanned=%d published=%d advanced=%v", res.KeysScanned, len(pub.payloads), store.advanced)
	}
}

func TestRunResetIgnoresCursor(t *testing.T) {
	store := &fakeStore{
		keys:   []pgstore.KeyTarget{{KeyID: 10}, {KeyID: 20}},
		chunks: map[int64][]pgstore.DispatchJob{10: {jobOf(1)}, 20: {jobOf(2)}},
		cells:  map[int64]int{10: 1, 20: 1},
		cursor: 20,
	}
	pub := &fakePub{}
	opts := baseOpts()
	opts.Reset = true
	res, err := Run(context.Background(), store, []Publisher{pub}, opts)
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if res.StartCursor != 0 {
		t.Fatalf("reset StartCursor = %d, want 0", res.StartCursor)
	}
	if res.FullyScheduled {
		t.Fatal("reset run reported FullyScheduled; want a real re-schedule")
	}
	if res.KeysScanned != 2 || len(pub.payloads) != 2 {
		t.Fatalf("reset scanned %d / published %d, want 2 / 2", res.KeysScanned, len(pub.payloads))
	}
}

func TestRunStopsCursorAtLastFlushedPageOnError(t *testing.T) {
	store := &fakeStore{
		keys: []pgstore.KeyTarget{{KeyID: 10}, {KeyID: 20}, {KeyID: 30}, {KeyID: 40}},
		chunks: map[int64][]pgstore.DispatchJob{
			10: {jobOf(1)}, 20: {jobOf(2)}, 30: {jobOf(3)}, 40: {jobOf(4)},
		},
		cells:      map[int64]int{10: 1, 20: 1, 30: 1, 40: 1},
		buildErrOn: 30,
	}
	opts := baseOpts()
	opts.pageSize = 2
	pub := &fakePub{}
	_, err := Run(context.Background(), store, []Publisher{pub}, opts)
	if err == nil {
		t.Fatal("Run returned nil; want the key-30 build error surfaced")
	}
	if got := store.advanced; len(got) != 1 || got[0] != 20 {
		t.Fatalf("cursor advances = %v, want [20] (stop at the last flushed page boundary)", got)
	}
}

func TestRunFailsLoudOnStaleWindow(t *testing.T) {
	store := &fakeStore{
		keys:    []pgstore.KeyTarget{{KeyID: 10}, {KeyID: 20}},
		chunks:  map[int64][]pgstore.DispatchJob{10: {jobOf(1)}, 20: {jobOf(2)}},
		cells:   map[int64]int{10: 1, 20: 1},
		staleOn: 20,
	}
	pub := &fakePub{}
	_, err := Run(context.Background(), store, []Publisher{pub}, baseOpts())
	if err == nil {
		t.Fatal("Run returned nil; want the key-20 stale-window drift surfaced loud")
	}
	if !strings.Contains(err.Error(), "ingest drift") {
		t.Fatalf("error = %v, want it to name the immutable-path ingest drift", err)
	}
	if got := store.advanced; len(got) != 0 {
		t.Fatalf("cursor advances = %v, want none (the page errored before its flush)", got)
	}
}

func TestRunAccumulatesBoundaryOverlap(t *testing.T) {
	store := &fakeStore{
		keys:     []pgstore.KeyTarget{{KeyID: 10}, {KeyID: 20}, {KeyID: 30}},
		chunks:   map[int64][]pgstore.DispatchJob{10: {jobOf(1)}, 20: {jobOf(2)}, 30: {jobOf(3)}},
		cells:    map[int64]int{10: 1, 20: 1, 30: 1},
		overlaps: map[int64]int{10: 5, 30: 7},
	}
	pub := &fakePub{}
	res, err := Run(context.Background(), store, []Publisher{pub}, baseOpts())
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if res.BoundaryOverlapSigs != 12 {
		t.Fatalf("BoundaryOverlapSigs = %d, want 12 (5 + 0 + 7)", res.BoundaryOverlapSigs)
	}
}

func jobSet(payloads [][]byte) map[string]int {
	m := make(map[string]int, len(payloads))
	for _, p := range payloads {
		m[string(p)]++
	}
	return m
}

func sameJobSet(a, b [][]byte) bool {
	ma, mb := jobSet(a), jobSet(b)
	if len(ma) != len(mb) {
		return false
	}
	for k, v := range ma {
		if mb[k] != v {
			return false
		}
	}
	return true
}

func TestRunParallelMatchesSerial(t *testing.T) {
	build := func() *fakeStore {
		return &fakeStore{
			keys: []pgstore.KeyTarget{{KeyID: 10}, {KeyID: 20}, {KeyID: 30}, {KeyID: 40}},
			chunks: map[int64][]pgstore.DispatchJob{
				10: {jobOf(1)}, 20: {jobOf(2, 3)}, 30: {jobOf(4)}, 40: {jobOf(5, 6, 7)},
			},
			cells: map[int64]int{10: 1, 20: 2, 30: 1, 40: 3},
		}
	}
	serialStore, serialPub := build(), &fakePub{}
	serialRes, err := Run(context.Background(), serialStore, []Publisher{serialPub}, baseOpts())
	if err != nil {
		t.Fatalf("serial Run: %v", err)
	}

	parStore, parPub := build(), &fakePub{}
	parOpts := baseOpts()
	parOpts.Concurrency = 3
	parRes, err := Run(context.Background(), parStore, []Publisher{parPub}, parOpts)
	if err != nil {
		t.Fatalf("parallel Run: %v", err)
	}

	if parRes != serialRes {
		t.Fatalf("parallel Result %+v != serial %+v (counts must match exactly)", parRes, serialRes)
	}
	if !sameJobSet(serialPub.snapshot(), parPub.snapshot()) {
		t.Fatalf("parallel published set %v != serial %v", parPub.snapshot(), serialPub.snapshot())
	}
	if got := parStore.advanced; len(got) != 1 || got[0] != 40 {
		t.Fatalf("parallel cursor advances = %v, want [40]", got)
	}
}

func TestRunParallelStopsCursorAtContiguousPrefix(t *testing.T) {
	gate := make(chan struct{})
	store := &fakeStore{
		keys: []pgstore.KeyTarget{{KeyID: 10}, {KeyID: 20}, {KeyID: 30}, {KeyID: 40}},
		chunks: map[int64][]pgstore.DispatchJob{
			10: {jobOf(1)}, 20: {jobOf(2)}, 30: {jobOf(3)}, 40: {jobOf(4)},
		},
		cells:    map[int64]int{10: 1, 20: 1, 30: 1, 40: 1},
		blockKey: 20,
		signalCh: gate,
	}
	pub := &fakePub{signalOn: "job-40-", signalCh: gate}
	opts := baseOpts()
	opts.Concurrency = 3
	res, err := Run(context.Background(), store, []Publisher{pub}, opts)
	if err == nil {
		t.Fatal("Run returned nil; want the gated key-20 failure surfaced")
	}
	if got := store.advanced; len(got) != 1 || got[0] != 10 {
		t.Fatalf("cursor advances = %v, want [10] (contiguous prefix before the first failure)", got)
	}
	if res.KeysScanned != 1 || res.LastCursor != 10 {
		t.Fatalf("result = %+v, want 1 key counted / LastCursor 10", res)
	}
	published := jobSet(pub.snapshot())
	if published["job-40-1"] == 0 {
		t.Fatalf("key 40 never published; the out-of-order path wasn't exercised: %v", published)
	}
}

func TestRunParallelExcludesKeyOnBuildFailure(t *testing.T) {
	store := &fakeStore{
		keys: []pgstore.KeyTarget{{KeyID: 10}, {KeyID: 20}, {KeyID: 30}},
		chunks: map[int64][]pgstore.DispatchJob{
			10: {jobOf(11)},
			20: {jobOf(21), jobOf(22)},
			30: {jobOf(31)},
		},
		cells:            map[int64]int{10: 1, 20: 1, 30: 1},
		buildErrOnEndSeq: 22,
	}
	pub := &fakePub{}
	opts := baseOpts()
	opts.Concurrency = 2
	_, err := Run(context.Background(), store, []Publisher{pub}, opts)
	if err == nil {
		t.Fatal("Run returned nil; want the key-20 second-chunk build failure surfaced")
	}
	if got := store.advanced; len(got) != 1 || got[0] != 10 {
		t.Fatalf("cursor advances = %v, want [10] (stop before the failed key 20)", got)
	}
	for _, p := range pub.snapshot() {
		if bytes.Contains(p, []byte("job-20")) {
			t.Fatalf("key 20 published %q; want nothing (batch never sent on a build failure)", p)
		}
	}
}

func TestRunExcludesKeyOnBatchPublishError(t *testing.T) {
	store := &fakeStore{
		keys: []pgstore.KeyTarget{{KeyID: 10}, {KeyID: 20}, {KeyID: 30}},
		chunks: map[int64][]pgstore.DispatchJob{
			10: {jobOf(1)}, 20: {jobOf(2)}, 30: {jobOf(3)},
		},
		cells: map[int64]int{10: 1, 20: 1, 30: 1},
	}
	pub := &fakePub{batchErrOn: "job-20"}
	_, err := Run(context.Background(), store, []Publisher{pub}, baseOpts())
	if err == nil {
		t.Fatal("Run returned nil; want the key-20 batch publish error surfaced")
	}
	if len(store.advanced) != 0 {
		t.Fatalf("cursor advances = %v, want none (page aborted at key 20 before its flush)", store.advanced)
	}
}

func TestRunPublishesKeyChunksAsOneBatch(t *testing.T) {
	store := &fakeStore{
		keys:   []pgstore.KeyTarget{{KeyID: 10}},
		chunks: map[int64][]pgstore.DispatchJob{10: {jobOf(1), jobOf(2), jobOf(3)}},
		cells:  map[int64]int{10: 1},
	}
	pub := &fakePub{}
	res, err := Run(context.Background(), store, []Publisher{pub}, baseOpts())
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if sizes := pub.batchSizesSnapshot(); len(sizes) != 1 || sizes[0] != 3 {
		t.Fatalf("batch sizes = %v, want [3] (a key's chunks go out as ONE batch, not per-chunk)", sizes)
	}
	if res.JobsPublished != 3 {
		t.Fatalf("JobsPublished = %d, want 3", res.JobsPublished)
	}
}

func TestRunParallelUsesPublisherPool(t *testing.T) {
	store := &fakeStore{
		keys: []pgstore.KeyTarget{{KeyID: 10}, {KeyID: 20}, {KeyID: 30}, {KeyID: 40}},
		chunks: map[int64][]pgstore.DispatchJob{
			10: {jobOf(1)}, 20: {jobOf(2)}, 30: {jobOf(3)}, 40: {jobOf(4)},
		},
		cells:     map[int64]int{10: 1, 20: 1, 30: 1, 40: 1},
		startN:    2,
		startGate: make(chan struct{}),
	}
	pubA, pubB := &fakePub{}, &fakePub{}
	opts := baseOpts()
	opts.Concurrency = 2
	res, err := Run(context.Background(), store, []Publisher{pubA, pubB}, opts)
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if la, lb := len(pubA.snapshot()), len(pubB.snapshot()); la == 0 || lb == 0 || la+lb != 4 {
		t.Fatalf("pool distribution: pubA=%d pubB=%d, want both > 0 summing to 4", la, lb)
	}
	if res.KeysScanned != 4 || res.JobsPublished != 4 || res.LastCursor != 40 {
		t.Fatalf("result = %+v, want 4 keys / 4 jobs / LastCursor 40", res)
	}
}

func TestRunPublishSubBatchesBounded(t *testing.T) {
	t.Run("message-count bound splits the batch", func(t *testing.T) {
		store := &fakeStore{
			keys:   []pgstore.KeyTarget{{KeyID: 10}},
			chunks: map[int64][]pgstore.DispatchJob{10: {jobOf(1), jobOf(2), jobOf(3), jobOf(4), jobOf(5)}},
			cells:  map[int64]int{10: 1},
		}
		pub := &fakePub{}
		opts := baseOpts()
		opts.batchMsgs = 2
		res, err := Run(context.Background(), store, []Publisher{pub}, opts)
		if err != nil {
			t.Fatalf("Run: %v", err)
		}
		if s := pub.batchSizesSnapshot(); len(s) != 3 || s[0] != 2 || s[1] != 2 || s[2] != 1 {
			t.Fatalf("batch sizes = %v, want [2 2 1] (message-count bound)", s)
		}
		if len(pub.snapshot()) != 5 || res.JobsPublished != 5 {
			t.Fatalf("published %d / JobsPublished %d, want 5 / 5", len(pub.snapshot()), res.JobsPublished)
		}
	})

	t.Run("byte bound splits; a job larger than the bound still publishes alone", func(t *testing.T) {
		store := &fakeStore{
			keys:   []pgstore.KeyTarget{{KeyID: 10}},
			chunks: map[int64][]pgstore.DispatchJob{10: {jobOf(1), jobOf(2), jobOf(3)}},
			cells:  map[int64]int{10: 1},
		}
		pub := &fakePub{}
		opts := baseOpts()
		opts.batchBytes = 4
		if _, err := Run(context.Background(), store, []Publisher{pub}, opts); err != nil {
			t.Fatalf("Run: %v", err)
		}
		if s := pub.batchSizesSnapshot(); len(s) != 3 || s[0] != 1 || s[1] != 1 || s[2] != 1 {
			t.Fatalf("batch sizes = %v, want [1 1 1] (byte bound; an over-bound job is never dropped)", s)
		}
	})
}

func TestRunFetchSubBatchBoundedByPoolRows(t *testing.T) {
	wide := func() pgstore.DispatchJob { return jobOf(1, 1000) }
	store := &fakeStore{
		keys:   []pgstore.KeyTarget{{KeyID: 10}},
		chunks: map[int64][]pgstore.DispatchJob{10: {wide(), wide(), wide(), wide(), wide()}},
		cells:  map[int64]int{10: 1},
	}
	pub := &fakePub{}
	opts := baseOpts()
	opts.fetchPoolRows = 2500
	res, err := Run(context.Background(), store, []Publisher{pub}, opts)
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if s := store.fetchBatchSizesSnapshot(); len(s) != 3 || s[0] != 2 || s[1] != 2 || s[2] != 1 {
		t.Fatalf("fetch sub-batch sizes = %v, want [2 2 1] (pinned-pool row budget bounds the fetch)", s)
	}
	if res.JobsPublished != 5 {
		t.Fatalf("JobsPublished = %d, want 5 (every chunk still scheduled exactly once)", res.JobsPublished)
	}
}

func TestRunFetchSubBatchOverBudgetChunkFetchesAlone(t *testing.T) {
	store := &fakeStore{
		keys:   []pgstore.KeyTarget{{KeyID: 10}},
		chunks: map[int64][]pgstore.DispatchJob{10: {jobOf(1, 1000), jobOf(1, 1000)}},
		cells:  map[int64]int{10: 1},
	}
	pub := &fakePub{}
	opts := baseOpts()
	opts.fetchPoolRows = 100
	res, err := Run(context.Background(), store, []Publisher{pub}, opts)
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if s := store.fetchBatchSizesSnapshot(); len(s) != 2 || s[0] != 1 || s[1] != 1 {
		t.Fatalf("fetch sub-batch sizes = %v, want [1 1] (an over-budget chunk fetches alone, no stall)", s)
	}
	if res.JobsPublished != 2 {
		t.Fatalf("JobsPublished = %d, want 2", res.JobsPublished)
	}
}

func TestRunParallelFlushesEachPage(t *testing.T) {
	store := &fakeStore{
		keys: []pgstore.KeyTarget{{KeyID: 10}, {KeyID: 20}, {KeyID: 30}},
		chunks: map[int64][]pgstore.DispatchJob{
			10: {jobOf(1)}, 20: {jobOf(2)}, 30: {jobOf(3)},
		},
		cells: map[int64]int{10: 1, 20: 1, 30: 1},
	}
	opts := baseOpts()
	opts.pageSize = 2
	opts.Concurrency = 2
	res, err := Run(context.Background(), store, []Publisher{&fakePub{}}, opts)
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if got := store.advanced; len(got) != 2 || got[0] != 20 || got[1] != 30 {
		t.Fatalf("cursor advances = %v, want [20 30] (one flush per 2-key page)", got)
	}
	if res.KeysScanned != 3 || res.LastCursor != 30 {
		t.Fatalf("result = %+v, want 3 keys scanned, LastCursor 30", res)
	}
}

func TestRunParallelNoFlushOnCancel(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	store := &fakeStore{
		keys: []pgstore.KeyTarget{{KeyID: 10}, {KeyID: 20}, {KeyID: 30}, {KeyID: 40}},
		chunks: map[int64][]pgstore.DispatchJob{
			10: {jobOf(1)}, 20: {jobOf(2)}, 30: {jobOf(3)}, 40: {jobOf(4)},
		},
		cells:       map[int64]int{10: 1, 20: 1, 30: 1, 40: 1},
		cancelOnKey: 20,
		cancel:      cancel,
	}
	opts := baseOpts()
	opts.Concurrency = 3
	res, err := Run(ctx, store, []Publisher{&fakePub{}}, opts)
	if err != context.Canceled {
		t.Fatalf("Run err = %v, want context.Canceled", err)
	}
	if len(store.advanced) != 0 {
		t.Fatalf("cursor advanced %v on cancel; want no flush (page re-done on resume)", store.advanced)
	}
	if res.LastCursor != 0 {
		t.Fatalf("LastCursor = %d on cancel, want 0 (unflushed)", res.LastCursor)
	}
}

func TestRunRejectsNegativeConcurrency(t *testing.T) {
	store := &fakeStore{keys: []pgstore.KeyTarget{{KeyID: 10}}}
	opts := baseOpts()
	opts.Concurrency = -5
	_, err := Run(context.Background(), store, []Publisher{&fakePub{}}, opts)
	if err == nil {
		t.Fatal("Run with a negative --concurrency returned nil; want a loud rejection")
	}
	if len(store.advanced) != 0 || store.axisNormCalls != 0 {
		t.Fatalf("rejected run did work: advanced=%v axisNormCalls=%d", store.advanced, store.axisNormCalls)
	}
}

func attrsMap(t *testing.T, attrs []any) map[string]any {
	t.Helper()
	if len(attrs)%2 != 0 {
		t.Fatalf("odd attr count %d: %v", len(attrs), attrs)
	}
	m := make(map[string]any, len(attrs)/2)
	for i := 0; i < len(attrs); i += 2 {
		k, ok := attrs[i].(string)
		if !ok {
			t.Fatalf("attr key %d not a string: %v", i, attrs[i])
		}
		m[k] = attrs[i+1]
	}
	return m
}

func TestProgressLine(t *testing.T) {
	m := attrsMap(t, progressLine(25, 100, 500, 50*time.Second, true))
	if m["keys"] != "25/100" || m["jobs"] != int64(500) || m["backpressured"] != true {
		t.Fatalf("core attrs = %v", m)
	}
	if m["pct"] != "25.0" {
		t.Fatalf("pct = %v, want 25.0", m["pct"])
	}
	if m["jobs_per_sec"] != "10.0" || m["keys_per_sec"] != "0.5" {
		t.Fatalf("rates = jobs %v keys %v, want 10.0 / 0.5", m["jobs_per_sec"], m["keys_per_sec"])
	}
	if m["eta"] != "2m30s" {
		t.Fatalf("eta = %v, want 2m30s", m["eta"])
	}

	m = attrsMap(t, progressLine(25, 0, 500, 50*time.Second, false))
	if _, ok := m["pct"]; ok {
		t.Fatalf("pct present with total=0: %v", m)
	}
	if _, ok := m["eta"]; ok {
		t.Fatalf("eta present with total=0: %v", m)
	}
	if m["keys_per_sec"] != "0.5" {
		t.Fatalf("keys_per_sec = %v with total=0, want 0.5", m["keys_per_sec"])
	}

	m = attrsMap(t, progressLine(25, 100, 500, 0, false))
	if _, ok := m["jobs_per_sec"]; ok {
		t.Fatalf("rates present at elapsed=0: %v", m)
	}
	if _, ok := m["eta"]; ok {
		t.Fatalf("eta present at elapsed=0: %v", m)
	}
	if m["pct"] != "25.0" {
		t.Fatalf("pct = %v at elapsed=0, want 25.0", m["pct"])
	}

	m = attrsMap(t, progressLine(100, 100, 900, 10*time.Second, false))
	if m["pct"] != "100.0" {
		t.Fatalf("pct = %v, want 100.0", m["pct"])
	}
	if _, ok := m["eta"]; ok {
		t.Fatalf("eta present when complete: %v", m)
	}

	m = attrsMap(t, progressLine(150, 100, 900, 10*time.Second, false))
	if m["pct"] != "100.0" {
		t.Fatalf("pct = %v with keysDone>total, want clamped 100.0", m["pct"])
	}
	if _, ok := m["eta"]; ok {
		t.Fatalf("eta present with keysDone>total: %v", m)
	}

	m = attrsMap(t, progressLine(0, 100, 3, 5*time.Second, false))
	if m["keys_per_sec"] != "0.0" {
		t.Fatalf("keys_per_sec = %v, want 0.0", m["keys_per_sec"])
	}
	if _, ok := m["eta"]; ok {
		t.Fatalf("eta present with 0 keys done: %v", m)
	}
}

type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.buf.Write(p)
}

func (s *syncBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.buf.String()
}

type stubReporter struct{ bp bool }

func (stubReporter) PublishBatch(context.Context, [][]byte) error { return nil }
func (s stubReporter) Backpressured() bool                        { return s.bp }

func TestStartHeartbeatEmitsLine(t *testing.T) {
	w := &syncBuffer{}
	log := slog.New(slog.NewTextHandler(w, nil))
	prog := &progress{}
	prog.keysScanned.Store(7)
	prog.jobsPublished.Store(42)
	stop := startHeartbeat(context.Background(), log, []Publisher{stubReporter{bp: true}}, prog, 100, time.Millisecond)

	deadline := time.Now().Add(2 * time.Second)
	for !strings.Contains(w.String(), "schedule: progress") {
		if time.Now().After(deadline) {
			stop()
			t.Fatalf("no heartbeat line within 2s; got %q", w.String())
		}
		time.Sleep(time.Millisecond)
	}
	stop()
	got := w.String()
	for _, want := range []string{"keys=7/100", "jobs=42", "backpressured=true", "pct=7.0"} {
		if !strings.Contains(got, want) {
			t.Fatalf("heartbeat line missing %q; got %q", want, got)
		}
	}
}

type countingReporter struct {
	mu    sync.Mutex
	bp    bool
	reads int
}

func (*countingReporter) PublishBatch(context.Context, [][]byte) error { return nil }
func (c *countingReporter) Backpressured() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.reads++
	return c.bp
}
func (c *countingReporter) readCount() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.reads
}

func TestStartHeartbeatAggregatesPoolBackpressure(t *testing.T) {
	w := &syncBuffer{}
	log := slog.New(slog.NewTextHandler(w, nil))
	r0 := &countingReporter{bp: true}
	r1 := &countingReporter{bp: false}
	r2 := &countingReporter{bp: true}
	stop := startHeartbeat(context.Background(), log, []Publisher{r0, r1, r2}, &progress{}, 100, time.Millisecond)

	deadline := time.Now().Add(2 * time.Second)
	for !strings.Contains(w.String(), "schedule: progress") {
		if time.Now().After(deadline) {
			stop()
			t.Fatalf("no heartbeat line within 2s; got %q", w.String())
		}
		time.Sleep(time.Millisecond)
	}
	stop()
	if !strings.Contains(w.String(), "backpressured=true") {
		t.Fatalf("heartbeat did not OR the pool's backpressure; got %q", w.String())
	}
	if r0.readCount() == 0 || r1.readCount() == 0 || r2.readCount() == 0 {
		t.Fatalf("reporters not all sampled: r0=%d r1=%d r2=%d, want all > 0", r0.readCount(), r1.readCount(), r2.readCount())
	}
}

type countingProbeReporter struct {
	mu     sync.Mutex
	failed bool
	reads  int
}

func (*countingProbeReporter) PublishBatch(context.Context, [][]byte) error { return nil }
func (c *countingProbeReporter) DamperProbeFailed() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.reads++
	return c.failed
}
func (c *countingProbeReporter) probeReads() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.reads
}

func TestStartHeartbeatAggregatesDamperProbeFailure(t *testing.T) {
	w := &syncBuffer{}
	log := slog.New(slog.NewTextHandler(w, nil))
	p0 := &countingProbeReporter{failed: false}
	p1 := &countingProbeReporter{failed: true}
	stop := startHeartbeat(context.Background(), log, []Publisher{p0, p1}, &progress{}, 100, time.Millisecond)

	deadline := time.Now().Add(2 * time.Second)
	for !strings.Contains(w.String(), "schedule: progress") {
		if time.Now().After(deadline) {
			stop()
			t.Fatalf("no heartbeat line within 2s; got %q", w.String())
		}
		time.Sleep(time.Millisecond)
	}
	stop()
	if !strings.Contains(w.String(), "damper_probe_failed=true") {
		t.Fatalf("heartbeat did not surface a pool damper-probe failure; got %q", w.String())
	}
	if p0.probeReads() == 0 || p1.probeReads() == 0 {
		t.Fatalf("probe reporters not all sampled: p0=%d p1=%d, want all > 0", p0.probeReads(), p1.probeReads())
	}
}

func TestRunWithLoggerEstimatesAxis(t *testing.T) {
	store := &fakeStore{
		keys:   []pgstore.KeyTarget{{KeyID: 10}, {KeyID: 20}, {KeyID: 30}},
		chunks: map[int64][]pgstore.DispatchJob{10: {jobOf(1)}, 20: {jobOf(2)}, 30: {jobOf(3)}},
		cells:  map[int64]int{10: 1, 20: 1, 30: 1},
		cursor: 10,
	}
	opts := baseOpts()
	opts.Logger = slog.New(slog.NewTextHandler(&syncBuffer{}, nil))
	res, err := Run(context.Background(), store, []Publisher{&fakePub{}}, opts)
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if store.estimateCalls != 1 {
		t.Fatalf("EstimateBackfillKeys called %d times, want 1", store.estimateCalls)
	}
	if store.estimateAfter != 10 {
		t.Fatalf("EstimateBackfillKeys afterKeyID = %d, want 10 (the resume cursor)", store.estimateAfter)
	}
	if res.KeysScanned != 2 || res.LastCursor != 30 {
		t.Fatalf("result = %+v, want 2 keys scanned past cursor 10, LastCursor 30", res)
	}
}

func TestRunWithLimitSkipsEstimate(t *testing.T) {
	store := &fakeStore{
		keys:   []pgstore.KeyTarget{{KeyID: 10}, {KeyID: 20}, {KeyID: 30}},
		chunks: map[int64][]pgstore.DispatchJob{10: {jobOf(1)}, 20: {jobOf(2)}, 30: {jobOf(3)}},
		cells:  map[int64]int{10: 1, 20: 1, 30: 1},
	}
	opts := baseOpts()
	opts.Logger = slog.New(slog.NewTextHandler(&syncBuffer{}, nil))
	opts.Limit = 2
	res, err := Run(context.Background(), store, []Publisher{&fakePub{}}, opts)
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if store.estimateCalls != 0 {
		t.Fatalf("EstimateBackfillKeys called %d times with --limit set, want 0 (denominator is the limit)", store.estimateCalls)
	}
	if res.KeysScanned != 2 {
		t.Fatalf("KeysScanned = %d, want 2 (bounded by --limit)", res.KeysScanned)
	}
}

func TestRunEstimateErrorIsNonFatal(t *testing.T) {
	store := &fakeStore{
		keys:        []pgstore.KeyTarget{{KeyID: 10}, {KeyID: 20}},
		chunks:      map[int64][]pgstore.DispatchJob{10: {jobOf(1)}, 20: {jobOf(2)}},
		cells:       map[int64]int{10: 1, 20: 1},
		estimateErr: errors.New("planner estimate boom"),
	}
	opts := baseOpts()
	buf := &syncBuffer{}
	opts.Logger = slog.New(slog.NewTextHandler(buf, nil))
	res, err := Run(context.Background(), store, []Publisher{&fakePub{}}, opts)
	if err != nil {
		t.Fatalf("Run must not fail on an ETA estimate error, got: %v", err)
	}
	if store.estimateCalls != 1 {
		t.Fatalf("EstimateBackfillKeys called %d times, want 1", store.estimateCalls)
	}
	if res.KeysScanned != 2 {
		t.Fatalf("KeysScanned = %d, want 2 (run proceeded despite estimate error)", res.KeysScanned)
	}
	if !strings.Contains(buf.String(), "ETA key estimate failed") {
		t.Fatalf("estimate error must be logged as a warning, got log: %q", buf.String())
	}
}
