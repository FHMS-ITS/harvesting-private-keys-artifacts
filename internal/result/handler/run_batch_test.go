package handler_test

import (
	"context"
	"log/slog"
	"os"
	"sync"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"bn/internal/attemptrow"
	"bn/internal/pgstore"
	"bn/internal/result/handler"
	v1 "bn/schemas/gen/go/biased_nonces/v1"
)

type fakeDelivery struct {
	body string
	mu   sync.Mutex
	ack  int
	rq   int
	drop int
}

func (d *fakeDelivery) Body() []byte { return []byte(d.body) }
func (d *fakeDelivery) Ack() error   { d.mu.Lock(); defer d.mu.Unlock(); d.ack++; return nil }
func (d *fakeDelivery) Nack(requeue bool) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if requeue {
		d.rq++
	} else {
		d.drop++
	}
	return nil
}
func (d *fakeDelivery) disposition() (ack, rq, drop int) {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.ack, d.rq, d.drop
}

type fakeStore struct {
	mu      sync.Mutex
	batches [][]pgstore.ResultItem
	summary pgstore.BatchSummary
	err     error
}

func (s *fakeStore) ApplyResultBatch(_ context.Context, items []pgstore.ResultItem) (pgstore.BatchSummary, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.batches = append(s.batches, append([]pgstore.ResultItem(nil), items...))
	return s.summary, s.err
}
func (s *fakeStore) calls() [][]pgstore.ResultItem {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([][]pgstore.ResultItem(nil), s.batches...)
}

type fakeCH struct {
	mu        sync.Mutex
	rows      []attemptrow.Row
	callCount int
	failUntil int
	failErr   error
}

func (c *fakeCH) InsertAttempts(_ context.Context, rows []attemptrow.Row) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.callCount++
	if c.callCount <= c.failUntil {
		return c.failErr
	}
	c.rows = append(c.rows, rows...)
	return nil
}
func (c *fakeCH) recorded() []attemptrow.Row {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]attemptrow.Row(nil), c.rows...)
}
func (c *fakeCH) count() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.callCount
}

func unitLogger() *slog.Logger { return slog.New(slog.NewTextHandler(os.Stderr, nil)) }

func goodResult(outcome v1.Outcome) *v1.AttackJobResult {
	att := &v1.AttemptResult{
		BiasType:       v1.BiasType_BIAS_TYPE_ZERO,
		BiasPosition:   1,
		BiasSize:       4,
		SignatureCount: 100,
		Normalized:     false,
		Outcome:        outcome,
		WallTimeUs:     1,
		CompletedAtMs:  1,
		WindowsTried:   1,
	}
	r := &v1.AttackJobResult{
		JobId:    newJobID(),
		Pubkey:   []byte("unit-pubkey-aaaaaaaaaaaaaaaaaaaaa"),
		Curve:    v1.Curve_CURVE_SECP256K1,
		Algo:     v1.Algo_ALGO_ECDSA,
		Source:   "test",
		Attempts: []*v1.AttemptResult{att},
	}
	if outcome == v1.Outcome_OUTCOME_SUCCESS {
		att.Payload = &v1.AttemptResult_RecoveredPrivateKey{RecoveredPrivateKey: []byte("recovered-unit-key")}
		r.RecoverySignatures = []*v1.SignatureRef{{R: testScalarBytes(2001), MsgHash: testScalarBytes(2002)}}
		r.WinningReduction = "flatter"
		r.WinningReductionParams = "{}"
	}
	return r
}

func goodDelivery(t *testing.T, outcome v1.Outcome) *fakeDelivery {
	t.Helper()
	body, err := proto.Marshal(&v1.AttackJobResultBatch{Results: []*v1.AttackJobResult{goodResult(outcome)}})
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	return &fakeDelivery{body: string(body)}
}

func runLoop(t *testing.T, h *handler.Handler, in <-chan handler.Delivery) (context.CancelFunc, func()) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); _ = h.Run(ctx, in) }()
	return cancel, func() { <-done }
}

func waitUntil(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", what)
}

func TestRunFlushesOnBatchSize(t *testing.T) {
	store := &fakeStore{}
	h := handler.New(store, &fakeCH{}, unitLogger(), nil, 3, time.Hour)
	ch := make(chan handler.Delivery, 3)
	ds := []*fakeDelivery{
		goodDelivery(t, v1.Outcome_OUTCOME_FAILURE),
		goodDelivery(t, v1.Outcome_OUTCOME_FAILURE),
		goodDelivery(t, v1.Outcome_OUTCOME_FAILURE),
	}
	for _, d := range ds {
		ch <- d
	}
	cancel, wait := runLoop(t, h, ch)
	defer wait()
	defer cancel()

	waitUntil(t, "one batch flushed", func() bool { return len(store.calls()) == 1 })
	batch := store.calls()[0]
	if len(batch) != 3 {
		t.Fatalf("batch size = %d, want 3", len(batch))
	}
	for i, d := range ds {
		waitUntil(t, "delivery acked", func() bool { a, _, _ := d.disposition(); return a == 1 })
		if a, rq, drop := ds[i].disposition(); a != 1 || rq != 0 || drop != 0 {
			t.Errorf("delivery %d disposition = ack:%d rq:%d drop:%d, want ack:1", i, a, rq, drop)
		}
	}
}

func TestRunSettlesMultiResultBatchWithOneAck(t *testing.T) {
	store := &fakeStore{}
	h := handler.New(store, &fakeCH{}, unitLogger(), nil, 1, time.Hour)
	ch := make(chan handler.Delivery, 1)
	d := &fakeDelivery{body: string(marshalBatch(
		goodResult(v1.Outcome_OUTCOME_FAILURE),
		goodResult(v1.Outcome_OUTCOME_FAILURE),
		goodResult(v1.Outcome_OUTCOME_FAILURE),
	))}
	ch <- d
	cancel, wait := runLoop(t, h, ch)
	defer wait()
	defer cancel()

	waitUntil(t, "batch settled", func() bool { return len(store.calls()) == 1 })
	if got := len(store.calls()[0]); got != 3 {
		t.Fatalf("settled %d results in the batch, want 3 (all K from one delivery)", got)
	}
	waitUntil(t, "delivery acked", func() bool { a, _, _ := d.disposition(); return a == 1 })
	if a, rq, drop := d.disposition(); a != 1 || rq != 0 || drop != 0 {
		t.Fatalf("disposition = ack:%d rq:%d drop:%d, want ack:1 (one ack settles the whole batch)", a, rq, drop)
	}
}

func TestRunSkipsInvalidInnerResult(t *testing.T) {
	store := &fakeStore{}
	h := handler.New(store, &fakeCH{}, unitLogger(), nil, 1, time.Hour)
	ch := make(chan handler.Delivery, 1)
	invalid := &v1.AttackJobResult{JobId: newJobID()}
	d := &fakeDelivery{body: string(marshalBatch(
		goodResult(v1.Outcome_OUTCOME_FAILURE),
		invalid,
		goodResult(v1.Outcome_OUTCOME_FAILURE),
	))}
	ch <- d
	cancel, wait := runLoop(t, h, ch)
	defer wait()
	defer cancel()

	waitUntil(t, "batch settled", func() bool { return len(store.calls()) == 1 })
	if got := len(store.calls()[0]); got != 2 {
		t.Fatalf("settled %d results, want 2 (the invalid inner result is skipped, siblings settle)", got)
	}
	waitUntil(t, "delivery acked", func() bool { a, _, _ := d.disposition(); return a == 1 })
	if a, rq, drop := d.disposition(); a != 1 || rq != 0 || drop != 0 {
		t.Fatalf("disposition = ack:%d rq:%d drop:%d, want ack:1 (invalid inner skipped, delivery NOT dropped)", a, rq, drop)
	}
}

func TestRunFlushesOnTimeout(t *testing.T) {
	store := &fakeStore{}
	h := handler.New(store, &fakeCH{}, unitLogger(), nil, 100, 40*time.Millisecond)
	ch := make(chan handler.Delivery, 1)
	d := goodDelivery(t, v1.Outcome_OUTCOME_FAILURE)
	ch <- d
	cancel, wait := runLoop(t, h, ch)
	defer wait()
	defer cancel()

	waitUntil(t, "timeout flush", func() bool { return len(store.calls()) == 1 })
	if got := store.calls()[0]; len(got) != 1 {
		t.Fatalf("flushed batch size = %d, want 1", len(got))
	}
	waitUntil(t, "delivery acked", func() bool { a, _, _ := d.disposition(); return a == 1 })
}

func TestRunIsolatesPoisonFromBatch(t *testing.T) {
	store := &fakeStore{}
	h := handler.New(store, &fakeCH{}, unitLogger(), nil, 100, 40*time.Millisecond)
	good1 := goodDelivery(t, v1.Outcome_OUTCOME_FAILURE)
	poison := &fakeDelivery{body: "not a valid proto"}
	good2 := goodDelivery(t, v1.Outcome_OUTCOME_FAILURE)
	ch := make(chan handler.Delivery, 3)
	for _, d := range []handler.Delivery{good1, poison, good2} {
		ch <- d
	}
	cancel, wait := runLoop(t, h, ch)
	defer wait()
	defer cancel()

	waitUntil(t, "good batch flushed", func() bool { return len(store.calls()) == 1 })
	if got := store.calls()[0]; len(got) != 2 {
		t.Fatalf("batch size = %d, want 2 (poison excluded)", len(got))
	}
	waitUntil(t, "poison dropped", func() bool { _, _, drop := poison.disposition(); return drop == 1 })
	if _, rq, _ := poison.disposition(); rq != 0 {
		t.Errorf("poison was requeued (rq=%d), want nack-without-requeue only", rq)
	}
	for _, d := range []*fakeDelivery{good1, good2} {
		waitUntil(t, "good acked", func() bool { a, _, _ := d.disposition(); return a == 1 })
	}
}

func TestRunLeavesPendingUnackedOnContextCancel(t *testing.T) {
	store := &fakeStore{}
	h := handler.New(store, &fakeCH{}, unitLogger(), nil, 100, time.Hour)
	ch := make(chan handler.Delivery)
	d := goodDelivery(t, v1.Outcome_OUTCOME_FAILURE)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); _ = h.Run(ctx, ch) }()
	ch <- d
	time.Sleep(50 * time.Millisecond)
	cancel()
	<-done
	if len(store.calls()) != 0 {
		t.Errorf("settled %d batches on cancel, want 0", len(store.calls()))
	}
	if a, rq, drop := d.disposition(); a != 0 || rq != 0 || drop != 0 {
		t.Errorf("pending delivery disposed on cancel (ack:%d rq:%d drop:%d), want untouched", a, rq, drop)
	}
}

func TestRunReturnsOnChannelClose(t *testing.T) {
	store := &fakeStore{}
	h := handler.New(store, &fakeCH{}, unitLogger(), nil, 100, time.Hour)
	ch := make(chan handler.Delivery)
	done := make(chan error, 1)
	go func() { done <- h.Run(context.Background(), ch) }()
	close(ch)
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("Run returned %v, want nil on channel close", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Run did not return after channel close")
	}
}
