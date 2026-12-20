package pgstore_test

import (
	"context"
	"testing"
	"time"

	"bn/internal/pgstore"
	v1 "bn/schemas/gen/go/biased_nonces/v1"
)

func TestScheduleNotifierFiresOnSignal(t *testing.T) {
	ctx := context.Background()
	s := newBareStore()

	d, err := s.Listen(ctx, "schedule", discardLogger())
	if err != nil {
		t.Fatalf("Listen: %v", err)
	}
	defer d.Close()

	n, err := s.StartScheduleNotifier(ctx, discardLogger())
	if err != nil {
		t.Fatalf("StartScheduleNotifier: %v", err)
	}
	defer n.Close()

	n.Signal()
	if !recvWake(t, d.C(), 5*time.Second) {
		t.Fatal("schedule notifier did not fire NOTIFY schedule after Signal")
	}
}

func TestScheduleNotifierQuietWithoutSignal(t *testing.T) {
	ctx := context.Background()
	s := newBareStore()

	d, err := s.Listen(ctx, "schedule", discardLogger())
	if err != nil {
		t.Fatalf("Listen: %v", err)
	}
	defer d.Close()

	n, err := s.StartScheduleNotifier(ctx, discardLogger())
	if err != nil {
		t.Fatalf("StartScheduleNotifier: %v", err)
	}
	defer n.Close()

	if recvWake(t, d.C(), 1*time.Second) {
		t.Fatal("schedule notifier fired NOTIFY without any Signal")
	}
}

func TestScheduleNotifierCoalescesBurstAndStaysLive(t *testing.T) {
	ctx := context.Background()
	s := newBareStore()

	d, err := s.Listen(ctx, "schedule", discardLogger())
	if err != nil {
		t.Fatalf("Listen: %v", err)
	}
	defer d.Close()

	n, err := s.StartScheduleNotifier(ctx, discardLogger())
	if err != nil {
		t.Fatalf("StartScheduleNotifier: %v", err)
	}
	defer n.Close()

	for i := 0; i < 1000; i++ {
		n.Signal()
	}
	if !recvWake(t, d.C(), 5*time.Second) {
		t.Fatal("a burst of Signals produced no NOTIFY")
	}
	select {
	case <-d.C():
	default:
	}
	n.Signal()
	if !recvWake(t, d.C(), 5*time.Second) {
		t.Fatal("notifier stopped firing after the first burst")
	}
}

func TestApplyIngestNoInTxNotify(t *testing.T) {
	reset(t)
	resetSigs(t)
	ctx := context.Background()

	lis := newBareStore()
	d, err := lis.Listen(ctx, "schedule", discardLogger())
	if err != nil {
		t.Fatalf("Listen: %v", err)
	}
	defer d.Close()

	s := newStore(t)
	pubkey := []byte("notify-none")
	keyID := keyIDOf(t, s, pubkey)
	if _, err := s.ApplyIngest(ctx, pgstore.IngestUpdate{
		Pubkey: pubkey, KeyID: keyID, Source: testSource, Normalized: false,
		Curve: v1.Curve_CURVE_SECP256K1, Algo: v1.Algo_ALGO_ECDSA, Sigs: realECDSASigs(t, 2),
	}); err != nil {
		t.Fatalf("ApplyIngest: %v", err)
	}
	if pendingScheduleCount(t) != 1 {
		t.Fatalf("pending rows = %d, want 1 (the enqueue itself must be unchanged)", pendingScheduleCount(t))
	}
	if recvWake(t, d.C(), 750*time.Millisecond) {
		t.Fatal("ingest fired an in-tx NOTIFY schedule — it must only Signal a ScheduleNotifier post-commit")
	}
}

func TestApplyIngestSignalsScheduleNotifier(t *testing.T) {
	reset(t)
	resetSigs(t)
	ctx := context.Background()

	lis := newBareStore()
	d, err := lis.Listen(ctx, "schedule", discardLogger())
	if err != nil {
		t.Fatalf("Listen: %v", err)
	}
	defer d.Close()

	s := newStore(t)
	n, err := s.StartScheduleNotifier(ctx, discardLogger())
	if err != nil {
		t.Fatalf("StartScheduleNotifier: %v", err)
	}
	defer n.Close()

	pubkey := []byte("notify-signal")
	keyID := keyIDOf(t, s, pubkey)
	if _, err := s.ApplyIngest(ctx, pgstore.IngestUpdate{
		Pubkey: pubkey, KeyID: keyID, Source: testSource, Normalized: false,
		Curve: v1.Curve_CURVE_SECP256K1, Algo: v1.Algo_ALGO_ECDSA, Sigs: realECDSASigs(t, 2),
	}); err != nil {
		t.Fatalf("ApplyIngest: %v", err)
	}
	if !recvWake(t, d.C(), 5*time.Second) {
		t.Fatal("ingest did not wake the dispatcher: applyIngestTx must Signal the ScheduleNotifier post-commit")
	}
}
