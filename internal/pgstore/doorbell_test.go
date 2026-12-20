package pgstore_test

import (
	"context"
	"testing"
	"time"
)

func recvWake(t *testing.T, c <-chan struct{}, timeout time.Duration) bool {
	t.Helper()
	select {
	case <-c:
		return true
	case <-time.After(timeout):
		return false
	}
}

func TestNotifyDoorbellWakesOnNotify(t *testing.T) {
	s := newBareStore()
	ctx := context.Background()
	d, err := s.Listen(ctx, "schedule", discardLogger())
	if err != nil {
		t.Fatalf("Listen: %v", err)
	}
	defer d.Close()

	if _, err := pool.Exec(ctx, "NOTIFY schedule"); err != nil {
		t.Fatalf("NOTIFY: %v", err)
	}
	if !recvWake(t, d.C(), 5*time.Second) {
		t.Fatal("doorbell did not fire on NOTIFY")
	}
}

func TestNotifyDoorbellCoalescesAndKeepsDraining(t *testing.T) {
	s := newBareStore()
	ctx := context.Background()
	d, err := s.Listen(ctx, "schedule", discardLogger())
	if err != nil {
		t.Fatalf("Listen: %v", err)
	}
	defer d.Close()

	if _, err := pool.Exec(ctx, "DO $$ BEGIN FOR i IN 1..64 LOOP PERFORM pg_notify('schedule', 'x'); END LOOP; END $$"); err != nil {
		t.Fatalf("burst NOTIFY: %v", err)
	}
	if !recvWake(t, d.C(), 5*time.Second) {
		t.Fatal("doorbell did not fire on burst")
	}
	select {
	case <-d.C():
	default:
	}
	if _, err := pool.Exec(ctx, "NOTIFY schedule"); err != nil {
		t.Fatalf("second NOTIFY: %v", err)
	}
	if !recvWake(t, d.C(), 5*time.Second) {
		t.Fatal("doorbell stopped draining after a burst")
	}
}

func TestNotifyDoorbellReconnectsAfterConnDrop(t *testing.T) {
	s := newBareStore()
	ctx := context.Background()
	d, err := s.Listen(ctx, "schedule", discardLogger())
	if err != nil {
		t.Fatalf("Listen: %v", err)
	}
	defer d.Close()

	if _, err := pool.Exec(ctx,
		"SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE query = 'LISTEN schedule' AND pid <> pg_backend_pid()"); err != nil {
		t.Fatalf("terminate listener backend: %v", err)
	}

	deadline := time.After(8 * time.Second)
	tick := time.NewTicker(150 * time.Millisecond)
	defer tick.Stop()
	for {
		select {
		case <-d.C():
			return
		case <-tick.C:
			if _, err := pool.Exec(ctx, "NOTIFY schedule"); err != nil {
				t.Fatalf("NOTIFY after drop: %v", err)
			}
		case <-deadline:
			t.Fatal("doorbell did not recover after its listen connection was dropped")
		}
	}
}

func TestNotifyDoorbellKeepsBackendXminClearUnderLoad(t *testing.T) {
	s := newBareStore()
	ctx := context.Background()
	d, err := s.Listen(ctx, "schedule", discardLogger())
	if err != nil {
		t.Fatalf("Listen: %v", err)
	}
	defer d.Close()

	if _, err := pool.Exec(ctx,
		"DO $$ BEGIN FOR i IN 1..2000 LOOP PERFORM pg_notify('schedule', repeat('x', 200)); END LOOP; END $$"); err != nil {
		t.Fatalf("flood NOTIFY: %v", err)
	}

	deadline := time.Now().Add(8 * time.Second)
	for {
		var pinned int
		if err := pool.QueryRow(ctx,
			"SELECT count(*) FROM pg_stat_activity WHERE query = 'LISTEN schedule' AND backend_xmin IS NOT NULL AND pid <> pg_backend_pid()").
			Scan(&pinned); err != nil {
			t.Fatalf("query backend_xmin: %v", err)
		}
		if pinned == 0 {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("listener backend_xmin stayed pinned under load (%d backends) — socket not drained", pinned)
		}
		time.Sleep(100 * time.Millisecond)
	}
}
