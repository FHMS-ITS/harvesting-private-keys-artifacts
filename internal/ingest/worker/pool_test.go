package worker_test

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"bn/internal/backpressure"
	"bn/internal/cache"
	"bn/internal/curve"
	"bn/internal/ingest/worker"
	"bn/internal/pgstore"
	v1 "bn/schemas/gen/go/biased_nonces/v1"
)

type deliveryRecorder struct {
	mu       sync.Mutex
	acks     int
	nacks    int
	requeued int
}

func (r *deliveryRecorder) ack() {
	r.mu.Lock()
	r.acks++
	r.mu.Unlock()
}

func (r *deliveryRecorder) nack(requeue bool) {
	r.mu.Lock()
	r.nacks++
	if requeue {
		r.requeued++
	}
	r.mu.Unlock()
}

func (r *deliveryRecorder) snapshot() (acks, nacks, requeued int) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.acks, r.nacks, r.requeued
}

type fakeDelivery struct {
	body []byte
	rec  *deliveryRecorder
}

func (d fakeDelivery) Body() []byte            { return d.body }
func (d fakeDelivery) Ack() error              { d.rec.ack(); return nil }
func (d fakeDelivery) Nack(requeue bool) error { d.rec.nack(requeue); return nil }

func closedDeliveries(ds []worker.Delivery) <-chan worker.Delivery {
	ch := make(chan worker.Delivery, len(ds))
	for _, d := range ds {
		ch <- d
	}
	close(ch)
	return ch
}

func TestAdaptForwardsAndClosesOnInputClose(t *testing.T) {
	rec := &deliveryRecorder{}
	in := make(chan fakeDelivery, 3)
	want := []string{"a", "b", "c"}
	for _, s := range want {
		in <- fakeDelivery{body: []byte(s), rec: rec}
	}
	close(in)

	var got []string
	for d := range worker.Adapt(context.Background(), in) {
		got = append(got, string(d.Body()))
	}
	if len(got) != len(want) {
		t.Fatalf("Adapt forwarded %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("Adapt forwarded %v, want %v (order preserved)", got, want)
		}
	}
}

func TestRunDrainsAndAcks(t *testing.T) {
	c := curve.Secp256k1
	w := newWorker(t, "src")
	seedParam(t, v1.Curve_CURVE_SECP256K1, v1.Algo_ALGO_ECDSA, 2)
	rec := &deliveryRecorder{}

	const n = 6
	pubkeys := make([][]byte, n)
	ds := make([]worker.Delivery, n)
	for i := 0; i < n; i++ {
		seed := uint64(30000 + i)
		pubkeys[i] = testPubkey(c, seed)
		b := &v1.Bundle{
			Pubkey: pubkeys[i], Curve: v1.Curve_CURVE_SECP256K1, Algo: v1.Algo_ALGO_ECDSA, Source: "src",
			Signatures: []*v1.Signature{
				testSig(c, seed, seed+100000, seed+200000),
				testSig(c, seed, seed+300000, seed+400000),
			},
		}
		ds[i] = fakeDelivery{body: marshal(t, b), rec: rec}
	}

	if err := w.Run(context.Background(), closedDeliveries(ds), 3, nil); err != nil {
		t.Fatalf("Run: %v", err)
	}

	if acks, nacks, _ := rec.snapshot(); acks != n || nacks != 0 {
		t.Fatalf("acks/nacks = %d/%d, want %d/0", acks, nacks, n)
	}
	for i, pk := range pubkeys {
		if count, _, _ := keyState(t, pk); count != 2 {
			t.Fatalf("key %d count = %d, want 2", i, count)
		}
	}
}

type keyIDAllocator struct {
	mu   sync.Mutex
	ids  map[string]int64
	next int64
}

func newKeyIDAllocator() *keyIDAllocator { return &keyIDAllocator{ids: map[string]int64{}} }

func (a *keyIDAllocator) get(pubkey []byte) int64 {
	a.mu.Lock()
	defer a.mu.Unlock()
	k := string(pubkey)
	if id, ok := a.ids[k]; ok {
		return id
	}
	a.next++
	a.ids[k] = a.next
	return a.next
}

type concurrencyStore struct {
	alloc       *keyIDAllocator
	mu          sync.Mutex
	inFlight    map[string]int
	maxPerKey   int
	maxDistinct int
}

func newConcurrencyStore() *concurrencyStore {
	return &concurrencyStore{
		alloc:    newKeyIDAllocator(),
		inFlight: map[string]int{},
	}
}

func (f *concurrencyStore) GetOrCreateKeyIDInserted(_ context.Context, pubkey []byte, _ v1.Curve, _ v1.Algo) (int64, bool, error) {
	id := f.alloc.get(pubkey)
	f.mu.Lock()
	k := string(pubkey)
	f.inFlight[k]++
	if f.inFlight[k] > f.maxPerKey {
		f.maxPerKey = f.inFlight[k]
	}
	distinct := 0
	for _, n := range f.inFlight {
		if n > 0 {
			distinct++
		}
	}
	if distinct > f.maxDistinct {
		f.maxDistinct = distinct
	}
	f.mu.Unlock()
	time.Sleep(25 * time.Millisecond)
	return id, true, nil
}

func (f *concurrencyStore) ApplyIngestFast(_ context.Context, u pgstore.IngestUpdate, _ bool) (bool, pgstore.RecoveryCause, bool, error) {
	f.mu.Lock()
	f.inFlight[string(u.Pubkey)]--
	f.mu.Unlock()
	return false, 0, false, nil
}

func (f *concurrencyStore) stats() (maxPerKey, maxDistinct int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.maxPerKey, f.maxDistinct
}

func resetForPoolTest(t *testing.T, source string) {
	t.Helper()
	ctx := context.Background()
	for _, tbl := range []string{"bn.pending_schedule", "bn.key_break_class", "bn.keys", "bn.signatures", "bn.pubkeys", "bn.attack_params", "bn.sources", "bn.pending_reuse", "bn.nonce_reuse_members", "bn.nonce_reuse"} {
		if _, err := pool.Exec(ctx, "TRUNCATE "+tbl+" CASCADE"); err != nil {
			t.Fatalf("reset %s: %v", tbl, err)
		}
	}
	if err := testRegistry.DeleteAll(); err != nil {
		t.Fatalf("reset nonce registry: %v", err)
	}
	if _, err := pool.Exec(ctx,
		"INSERT INTO bn.sources (source, normalized) VALUES ($1, false)", source); err != nil {
		t.Fatalf("seed source: %v", err)
	}
}

func freshSources(t *testing.T) *cache.Sources {
	t.Helper()
	sources := cache.NewSources(newTestStore().LoadSources)
	if err := sources.Refresh(context.Background()); err != nil {
		t.Fatalf("sources refresh: %v", err)
	}
	return sources
}

func TestRunSerializesSameKeyParallelizesDistinct(t *testing.T) {
	c := curve.Secp256k1
	resetForPoolTest(t, "src")
	sources := freshSources(t)
	fake := newConcurrencyStore()
	w := worker.New(fake, sources, slog.New(slog.NewTextHandler(io.Discard, nil)), nil)

	const keys = 8
	const perKey = 3
	rec := &deliveryRecorder{}
	ds := make([]worker.Delivery, 0, keys*perKey)
	for ki := 0; ki < keys; ki++ {
		seed := uint64(40000 + ki*1000)
		pk := testPubkey(c, seed)
		for bi := 0; bi < perKey; bi++ {
			b := &v1.Bundle{
				Pubkey: pk, Curve: v1.Curve_CURVE_SECP256K1, Algo: v1.Algo_ALGO_ECDSA, Source: "src",
				Signatures: []*v1.Signature{testSig(c, seed, seed+uint64(bi)+1, seed+uint64(bi)+500)},
			}
			ds = append(ds, fakeDelivery{body: marshal(t, b), rec: rec})
		}
	}

	if err := w.Run(context.Background(), closedDeliveries(ds), keys, nil); err != nil {
		t.Fatalf("Run: %v", err)
	}

	maxPerKey, maxDistinct := fake.stats()
	if maxPerKey != 1 {
		t.Fatalf("max same-pubkey overlap = %d, want 1 (a key's bundles must be serial)", maxPerKey)
	}
	if maxDistinct < 2 {
		t.Fatalf("max distinct pubkeys in flight = %d, want >= 2 (no real cross-key parallelism)", maxDistinct)
	}
	if acks, nacks, _ := rec.snapshot(); acks != keys*perKey || nacks != 0 {
		t.Fatalf("acks/nacks = %d/%d, want %d/0", acks, nacks, keys*perKey)
	}
}

func ingestSeqStats(t *testing.T, source string) (rows, distinctSeq uint64) {
	t.Helper()
	if err := pool.QueryRow(context.Background(),
		"SELECT count(*), count(DISTINCT ingest_seq) FROM bn.signatures WHERE source = $1", source).
		Scan(&rows, &distinctSeq); err != nil {
		t.Fatalf("query ingest_seq stats: %v", err)
	}
	return
}

func TestRunIngestSeqMonotonicUnderConcurrency(t *testing.T) {
	c := curve.Secp256k1
	const source = "ingestseq-src"
	w := newWorker(t, source)

	const keys = 50
	rec := &deliveryRecorder{}
	ds := make([]worker.Delivery, 0, keys)
	for ki := 0; ki < keys; ki++ {
		seed := uint64(50000 + ki*1000)
		b := &v1.Bundle{
			Pubkey: testPubkey(c, seed), Curve: v1.Curve_CURVE_SECP256K1, Algo: v1.Algo_ALGO_ECDSA, Source: source,
			Signatures: []*v1.Signature{
				testSig(c, seed, seed+1, seed+2),
				testSig(c, seed, seed+3, seed+4),
			},
		}
		ds = append(ds, fakeDelivery{body: marshal(t, b), rec: rec})
	}

	if err := w.Run(context.Background(), closedDeliveries(ds), 16, nil); err != nil {
		t.Fatalf("Run: %v", err)
	}

	rows, distinctSeq := ingestSeqStats(t, source)
	const wantRows = keys * 2
	if rows != wantRows {
		t.Fatalf("stored rows = %d, want %d", rows, wantRows)
	}
	if distinctSeq != rows {
		t.Fatalf("distinct ingest_seq = %d, want %d (== rows: an ordinal collision under concurrency)", distinctSeq, rows)
	}
}

type blockingStore struct {
	started chan struct{}
	once    sync.Once
}

func (f *blockingStore) GetOrCreateKeyIDInserted(ctx context.Context, _ []byte, _ v1.Curve, _ v1.Algo) (int64, bool, error) {
	f.once.Do(func() { close(f.started) })
	<-ctx.Done()
	return 0, false, ctx.Err()
}

func (f *blockingStore) ApplyIngestFast(context.Context, pgstore.IngestUpdate, bool) (bool, pgstore.RecoveryCause, bool, error) {
	return false, 0, false, nil
}

func TestRunShutdownRedeliversInFlight(t *testing.T) {
	c := curve.Secp256k1
	resetForPoolTest(t, "src")
	sources := freshSources(t)
	fake := &blockingStore{started: make(chan struct{})}
	w := worker.New(fake, sources, slog.New(slog.NewTextHandler(io.Discard, nil)), nil)

	ctx, cancel := context.WithCancel(context.Background())
	rec := &deliveryRecorder{}
	b := &v1.Bundle{
		Pubkey: testPubkey(c, 60001), Curve: v1.Curve_CURVE_SECP256K1, Algo: v1.Algo_ALGO_ECDSA, Source: "src",
		Signatures: []*v1.Signature{testSig(c, 60001, 60002, 60003)},
	}
	deliveries := make(chan worker.Delivery, 1)
	deliveries <- fakeDelivery{body: marshal(t, b), rec: rec}

	done := make(chan error, 1)
	go func() { done <- w.Run(ctx, deliveries, 4, nil) }()

	select {
	case <-fake.started:
	case <-time.After(5 * time.Second):
		t.Fatal("no bundle reached the probe within 5s")
	}
	cancel()

	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("Run returned %v, want context.Canceled", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Run did not return within 5s of cancellation")
	}

	if _, nacks, requeued := rec.snapshot(); nacks != 1 || requeued != 1 {
		t.Fatalf("nacks/requeued = %d/%d, want 1/1 (in-flight bundle must redeliver)", nacks, requeued)
	}
}

func TestRunNacksPoisonWithoutRequeue(t *testing.T) {
	resetForPoolTest(t, "src")
	fake := newConcurrencyStore()
	w := worker.New(fake, freshSources(t), slog.New(slog.NewTextHandler(io.Discard, nil)), nil)

	rec := &deliveryRecorder{}
	poison := fakeDelivery{body: []byte{0x0a, 0x05}, rec: rec}

	if err := w.Run(context.Background(), closedDeliveries([]worker.Delivery{poison}), 2, nil); err != nil {
		t.Fatalf("Run: %v", err)
	}
	if acks, nacks, requeued := rec.snapshot(); acks != 0 || nacks != 1 || requeued != 0 {
		t.Fatalf("acks/nacks/requeued = %d/%d/%d, want 0/1/0 (poison dropped, not requeued)", acks, nacks, requeued)
	}
	if maxPerKey, _ := fake.stats(); maxPerKey != 0 {
		t.Fatalf("fake store saw %d in-flight; poison must never reach a slot/probe", maxPerKey)
	}
}

func TestRunShutdownDrainsBufferedJobs(t *testing.T) {
	c := curve.Secp256k1
	resetForPoolTest(t, "src")
	fake := &blockingStore{started: make(chan struct{})}
	w := worker.New(fake, freshSources(t), slog.New(slog.NewTextHandler(io.Discard, nil)), nil)

	const n = 4
	ctx, cancel := context.WithCancel(context.Background())
	rec := &deliveryRecorder{}
	ds := make([]worker.Delivery, n)
	for i := 0; i < n; i++ {
		b := &v1.Bundle{
			Pubkey: testPubkey(c, uint64(61000+i)), Curve: v1.Curve_CURVE_SECP256K1, Algo: v1.Algo_ALGO_ECDSA, Source: "src",
			Signatures: []*v1.Signature{testSig(c, uint64(61000+i), uint64(61000+i)+1, uint64(61000+i)+2)},
		}
		ds[i] = fakeDelivery{body: marshal(t, b), rec: rec}
	}
	done := make(chan error, 1)
	go func() { done <- w.Run(ctx, closedDeliveries(ds), 1, nil) }()

	select {
	case <-fake.started:
	case <-time.After(5 * time.Second):
		t.Fatal("no bundle reached the probe within 5s")
	}
	cancel()

	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("Run did not return within 5s of cancellation")
	}
	if _, nacks, requeued := rec.snapshot(); nacks != n || requeued != n {
		t.Fatalf("nacks/requeued = %d/%d, want %d/%d (every buffered + in-flight job must redeliver)", nacks, requeued, n, n)
	}
}

func TestRunPausesDispatchUntilScheduledDrains(t *testing.T) {
	c := curve.Secp256k1
	resetForPoolTest(t, "src")
	fake := newConcurrencyStore()
	w := worker.New(fake, freshSources(t), slog.New(slog.NewTextHandler(io.Discard, nil)), nil)

	const n = 4
	rec := &deliveryRecorder{}
	deliveries := make(chan worker.Delivery, n)
	for i := 0; i < n; i++ {
		seed := uint64(62000 + i)
		b := &v1.Bundle{
			Pubkey: testPubkey(c, seed), Curve: v1.Curve_CURVE_SECP256K1, Algo: v1.Algo_ALGO_ECDSA, Source: "src",
			Signatures: []*v1.Signature{testSig(c, seed, seed+1, seed+2)},
		}
		deliveries <- fakeDelivery{body: marshal(t, b), rec: rec}
	}

	var depth atomic.Int64
	depth.Store(1000)
	gate, err := backpressure.NewQueueGate(
		func() (int, error) { return int(depth.Load()), nil },
		100, 10, 5*time.Millisecond, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatalf("NewQueueGate: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- w.Run(ctx, deliveries, n, gate) }()

	time.Sleep(100 * time.Millisecond)
	if acks, nacks, _ := rec.snapshot(); acks != 0 || nacks != 0 {
		t.Fatalf("while flooded: acks/nacks = %d/%d, want 0/0 (dispatch must pause)", acks, nacks)
	}
	if maxPerKey, _ := fake.stats(); maxPerKey != 0 {
		t.Fatalf("while flooded the store saw %d bundle(s); a paused dispatcher must reach neither slot nor store", maxPerKey)
	}

	depth.Store(0)
	deadline := time.After(10 * time.Second)
	for {
		if acks, _, _ := rec.snapshot(); acks == n {
			break
		}
		select {
		case <-deadline:
			acks, nacks, _ := rec.snapshot()
			t.Fatalf("after drain: acks/nacks = %d/%d, want %d/0 (every window must still be scheduled)", acks, nacks, n)
		case <-time.After(5 * time.Millisecond):
		}
	}

	cancel()
	select {
	case err := <-done:
		if err != nil && !errors.Is(err, context.Canceled) {
			t.Fatalf("Run returned %v, want nil or context.Canceled", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Run did not return within 5s of cancellation")
	}
}

type convoyStore struct {
	alloc   *keyIDAllocator
	hot     string
	release chan struct{}
}

func newConvoyStore(hot []byte) *convoyStore {
	return &convoyStore{alloc: newKeyIDAllocator(), hot: string(hot), release: make(chan struct{})}
}

func (f *convoyStore) GetOrCreateKeyIDInserted(ctx context.Context, pubkey []byte, _ v1.Curve, _ v1.Algo) (int64, bool, error) {
	if string(pubkey) == f.hot {
		select {
		case <-f.release:
		case <-ctx.Done():
			return 0, false, ctx.Err()
		}
	}
	return f.alloc.get(pubkey), true, nil
}

func (f *convoyStore) ApplyIngestFast(context.Context, pgstore.IngestUpdate, bool) (bool, pgstore.RecoveryCause, bool, error) {
	return false, 0, false, nil
}

func TestRunColdKeysProgressWhileHotSlotFloods(t *testing.T) {
	c := curve.Secp256k1
	resetForPoolTest(t, "src")
	sources := freshSources(t)

	const conc = 4
	hotSeed := uint64(70000)
	hotPub := testPubkey(c, hotSeed)
	hotSlot := worker.SlotIndex(hotPub, conc)

	fake := newConvoyStore(hotPub)
	w := worker.New(fake, sources, slog.New(slog.NewTextHandler(io.Discard, nil)), nil)

	rec := &deliveryRecorder{}

	const hotN = worker.SlotCapacity * 3
	ds := make([]worker.Delivery, 0, hotN+8)
	for i := 0; i < hotN; i++ {
		b := &v1.Bundle{
			Pubkey: hotPub, Curve: v1.Curve_CURVE_SECP256K1, Algo: v1.Algo_ALGO_ECDSA, Source: "src",
			Signatures: []*v1.Signature{testSig(c, hotSeed, hotSeed+uint64(i)+1, hotSeed+uint64(i)+1000)},
		}
		ds = append(ds, fakeDelivery{body: marshal(t, b), rec: rec})
	}

	const coldKeys = 6
	coldSeen := 0
	for seed := uint64(71000); coldSeen < coldKeys; seed++ {
		pk := testPubkey(c, seed)
		if worker.SlotIndex(pk, conc) == hotSlot {
			continue
		}
		coldSeen++
		b := &v1.Bundle{
			Pubkey: pk, Curve: v1.Curve_CURVE_SECP256K1, Algo: v1.Algo_ALGO_ECDSA, Source: "src",
			Signatures: []*v1.Signature{testSig(c, seed, seed+1, seed+2)},
		}
		ds = append(ds, fakeDelivery{body: marshal(t, b), rec: rec})
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	done := make(chan error, 1)
	go func() { done <- w.Run(ctx, closedDeliveries(ds), conc, nil) }()

	deadline := time.After(3 * time.Second)
	for {
		if acks, _, _ := rec.snapshot(); acks >= coldKeys {
			break
		}
		select {
		case <-deadline:
			acks, nacks, _ := rec.snapshot()
			t.Fatalf("cold keys starved: acks=%d nacks=%d, want >= %d while the hot slot floods (dispatcher head-of-line block)", acks, nacks, coldKeys)
		case <-time.After(5 * time.Millisecond):
		}
	}

	close(fake.release)
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("Run: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Run did not return after releasing the hot key")
	}
	if acks, nacks, _ := rec.snapshot(); acks != len(ds) || nacks != 0 {
		t.Fatalf("final acks/nacks = %d/%d, want %d/0", acks, nacks, len(ds))
	}
}
