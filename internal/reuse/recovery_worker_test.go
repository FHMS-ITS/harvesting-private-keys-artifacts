package reuse

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgconn"

	"bn/internal/pgstore"
)

func discardLog() *slog.Logger { return slog.New(slog.NewTextHandler(io.Discard, nil)) }

type fakeRecoveryStore struct {
	pending     int
	drains      int
	transitions []pgstore.ReuseTransitions
	skips       []pgstore.ReuseSkips
	failNext    error
	onDrained   func()
}

func (f *fakeRecoveryStore) ProcessNextPendingReuse(ctx context.Context, solve pgstore.ComponentSolveFunc, memo *pgstore.ReuseSolveMemo) (bool, pgstore.ReuseTransitions, pgstore.ReuseSkips, error) {
	if f.failNext != nil {
		err := f.failNext
		f.failNext = nil
		return false, nil, nil, err
	}
	if f.pending <= 0 {
		if f.onDrained != nil {
			f.onDrained()
		}
		return false, nil, nil, nil
	}
	var tr pgstore.ReuseTransitions
	if f.drains < len(f.transitions) {
		tr = f.transitions[f.drains]
	}
	var sk pgstore.ReuseSkips
	if f.drains < len(f.skips) {
		sk = f.skips[f.drains]
	}
	f.pending--
	f.drains++
	return true, tr, sk, nil
}

type fakeMetrics struct {
	broken    map[pgstore.RecoveryCause]int
	skipped   map[int16]int
	deadlocks int
}

func (f *fakeMetrics) ReuseKeysBroken(cause pgstore.RecoveryCause, n int) {
	if f.broken == nil {
		f.broken = map[pgstore.RecoveryCause]int{}
	}
	f.broken[cause] += n
}

func (f *fakeMetrics) ReuseComponentsSkipped(curve int16, n int) {
	if f.skipped == nil {
		f.skipped = map[int16]int{}
	}
	f.skipped[curve] += n
}

func (f *fakeMetrics) ReuseDeadlocks(n int) { f.deadlocks += n }

type fakeDoorbell struct{ ch chan struct{} }

func newFakeDoorbell() *fakeDoorbell { return &fakeDoorbell{ch: make(chan struct{}, 1)} }

func (d *fakeDoorbell) C() <-chan struct{} { return d.ch }

func (d *fakeDoorbell) ring() {
	select {
	case d.ch <- struct{}{}:
	default:
	}
}

func newTestWorker(store RecoveryStore, doorbell Doorbell, metrics RecoveryMetrics, pollInterval time.Duration) *RecoveryWorker {
	return &RecoveryWorker{
		store:    store,
		doorbell: doorbell,
		solve: func(m []pgstore.ReuseMember) ([]pgstore.NonceReuseFinding, []pgstore.SharedNonceRecovery, int, error) {
			return nil, nil, 0, nil
		},
		metrics:      metrics,
		pollInterval: pollInterval,
		log:          discardLog(),
	}
}

func TestRecoveryWorkerDrainsOnStartupThenStops(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	fs := &fakeRecoveryStore{pending: 3, onDrained: cancel}
	w := newTestWorker(fs, newFakeDoorbell(), &fakeMetrics{}, time.Hour)

	err := w.Run(ctx)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("Run returned %v, want context.Canceled", err)
	}
	if fs.drains != 3 {
		t.Fatalf("drained %d on startup, want 3 (whole queue before waiting)", fs.drains)
	}
}

func TestRecoveryWorkerContinuesAfterDrainError(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	fs := &fakeRecoveryStore{failNext: errors.New("transient db blip"), onDrained: cancel}
	d := newFakeDoorbell()
	d.ring()
	w := newTestWorker(fs, d, &fakeMetrics{}, time.Hour)
	if err := w.Run(ctx); !errors.Is(err, context.Canceled) {
		t.Fatalf("Run = %v, want context.Canceled (drain error swallowed + retried)", err)
	}
}

func TestRecoveryWorkerDrainsOnDoorbell(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	fs := &fakeRecoveryStore{}
	drained := 0
	fs.onDrained = func() {
		drained++
		if drained == 1 {
			fs.pending = 1
		} else {
			cancel()
		}
	}
	d := newFakeDoorbell()
	d.ring()
	w := newTestWorker(fs, d, &fakeMetrics{}, time.Hour)
	if err := w.Run(ctx); !errors.Is(err, context.Canceled) {
		t.Fatalf("Run = %v, want context.Canceled", err)
	}
	if fs.drains != 1 {
		t.Fatalf("drained %d, want 1 (the doorbell ring re-drove the drain)", fs.drains)
	}
}

func TestRecoveryWorkerPollFallbackDrains(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	fs := &fakeRecoveryStore{}
	drained := 0
	fs.onDrained = func() {
		drained++
		if drained == 1 {
			fs.pending = 1
		} else {
			cancel()
		}
	}
	w := newTestWorker(fs, newFakeDoorbell(), &fakeMetrics{}, 5*time.Millisecond)
	if err := w.Run(ctx); !errors.Is(err, context.Canceled) {
		t.Fatalf("Run = %v, want context.Canceled", err)
	}
	if fs.drains != 1 {
		t.Fatalf("drained %d, want 1 (poll fallback re-drove the drain without a notification)", fs.drains)
	}
}

func TestRecoveryWorkerMetersPerCauseBreaks(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	fs := &fakeRecoveryStore{
		pending: 2,
		transitions: []pgstore.ReuseTransitions{
			{pgstore.CauseSharedNonce: 2},
			{pgstore.CauseSharedNonce: 1, pgstore.CauseDupNonce: 1},
		},
		onDrained: cancel,
	}
	fm := &fakeMetrics{}
	w := newTestWorker(fs, newFakeDoorbell(), fm, time.Hour)
	if err := w.Run(ctx); !errors.Is(err, context.Canceled) {
		t.Fatalf("Run = %v, want context.Canceled", err)
	}
	if got := fm.broken[pgstore.CauseSharedNonce]; got != 3 {
		t.Fatalf("shared-nonce breaks metered = %d, want 3 (2 + 1 across the two drains)", got)
	}
	if got := fm.broken[pgstore.CauseDupNonce]; got != 1 {
		t.Fatalf("dup-nonce breaks metered = %d, want 1", got)
	}
}

func TestRecoveryWorkerMetersDeadlock(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	fs := &fakeRecoveryStore{
		failNext:  &pgconn.PgError{Code: "40P01", Message: "deadlock detected"},
		onDrained: cancel,
	}
	d := newFakeDoorbell()
	d.ring()
	fm := &fakeMetrics{}
	w := newTestWorker(fs, d, fm, time.Hour)
	if err := w.Run(ctx); !errors.Is(err, context.Canceled) {
		t.Fatalf("Run = %v, want context.Canceled (40P01 swallowed, not propagated)", err)
	}
	if fm.deadlocks != 1 {
		t.Fatalf("deadlocks metered = %d, want 1 (the 40P01 must reach bn_reuse_deadlock_total)", fm.deadlocks)
	}
}

func TestRecoveryWorkerMetersComponentSkips(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	const secp = int16(1)
	fs := &fakeRecoveryStore{
		pending:   2,
		skips:     []pgstore.ReuseSkips{{secp: 1}, {secp: 2}},
		onDrained: cancel,
	}
	fm := &fakeMetrics{}
	w := newTestWorker(fs, newFakeDoorbell(), fm, time.Hour)
	if err := w.Run(ctx); !errors.Is(err, context.Canceled) {
		t.Fatalf("Run = %v, want context.Canceled", err)
	}
	if got := fm.skipped[secp]; got != 3 {
		t.Fatalf("secp256k1 skips metered = %d, want 3 (1 + 2 across the two drains)", got)
	}
}
