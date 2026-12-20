package pgstore_test

import (
	"context"
	"testing"
	"time"

	"bn/internal/pgstore"
	v1 "bn/schemas/gen/go/biased_nonces/v1"
)

func pendingScheduleCount(t *testing.T) int {
	t.Helper()
	var n int
	if err := pool.QueryRow(context.Background(),
		`SELECT count(*) FROM bn.pending_schedule`).Scan(&n); err != nil {
		t.Fatalf("count pending_schedule: %v", err)
	}
	return n
}

func TestEnqueuePendingScheduleDoesNotBlockOnLockedRow(t *testing.T) {
	reset(t)
	resetSigs(t)
	s := newStore(t)
	ctx := context.Background()
	pubkey := []byte("drain-deadlock")
	keyID := keyIDOf(t, s, pubkey)

	if _, err := s.ApplyIngest(ctx, pgstore.IngestUpdate{
		Pubkey: pubkey, KeyID: keyID, Source: testSource, Normalized: false,
		Curve: v1.Curve_CURVE_SECP256K1, Algo: v1.Algo_ALGO_ECDSA, Sigs: realECDSASigs(t, 2),
	}); err != nil {
		t.Fatalf("first ApplyIngest: %v", err)
	}
	if pendingScheduleCount(t) != 1 {
		t.Fatalf("pending rows after first ingest = %d, want 1", pendingScheduleCount(t))
	}

	tx1, err := pool.Begin(ctx)
	if err != nil {
		t.Fatalf("begin tx1: %v", err)
	}
	defer tx1.Rollback(ctx)
	var lockedKey int64
	if err := tx1.QueryRow(ctx,
		`SELECT key_id FROM bn.pending_schedule WHERE key_id=$1 AND source=$2 FOR UPDATE`,
		keyID, testSource).Scan(&lockedKey); err != nil {
		t.Fatalf("lock pending row: %v", err)
	}

	done := make(chan error, 1)
	go func() {
		_, e := s.ApplyIngest(ctx, pgstore.IngestUpdate{
			Pubkey: pubkey, KeyID: keyID, Source: testSource, Normalized: false,
			Curve: v1.Curve_CURVE_SECP256K1, Algo: v1.Algo_ALGO_ECDSA, Sigs: realECDSASigs(t, 1),
		})
		done <- e
	}()
	select {
	case e := <-done:
		if e != nil {
			t.Fatalf("second ApplyIngest errored: %v", e)
		}
	case <-time.After(4 * time.Second):
		t.Fatal("ApplyIngest blocked — its enqueue's ON CONFLICT DO NOTHING waited on the FOR UPDATE-held pending row; DO UPDATE would deadlock here (REVIEW #5)")
	}
	if err := tx1.Rollback(ctx); err != nil {
		t.Fatalf("rollback tx1: %v", err)
	}
}

func TestDispatchOffThenOnDoesNotReEmitHistory(t *testing.T) {
	reset(t)
	resetSigs(t)
	ctx := context.Background()
	pubkey := []byte("drain-offon")
	seedGridColumn(t, 20, 2, 200)

	off := newBareStore()
	off.DisableScheduling()
	keyID := keyIDOf(t, off, pubkey)
	if _, err := off.ApplyIngest(ctx, pgstore.IngestUpdate{
		Pubkey: pubkey, KeyID: keyID, Source: testSource, Normalized: false,
		Curve: v1.Curve_CURVE_SECP256K1, Algo: v1.Algo_ALGO_ECDSA, Sigs: realECDSASigs(t, 10),
	}); err != nil {
		t.Fatalf("off ApplyIngest: %v", err)
	}
	if pendingScheduleCount(t) == 0 {
		t.Fatal("off scheduling must still enqueue pending_schedule (REVIEW #7)")
	}
	driveDispatch(t, off)
	if n := dispatchedCount(t, pubkey); n != 0 {
		t.Fatalf("off dispatch published %d jobs, want 0", n)
	}
	if _, wm, _, _ := keyRow(t, pubkey); wm != 10 {
		t.Fatalf("watermark after off = %d, want 10 (off still advances it — REVIEW #7)", wm)
	}

	on := newStore(t)
	if _, err := on.ApplyIngest(ctx, pgstore.IngestUpdate{
		Pubkey: pubkey, KeyID: keyID, Source: testSource, Normalized: false,
		Curve: v1.Curve_CURVE_SECP256K1, Algo: v1.Algo_ALGO_ECDSA, Sigs: realECDSASigs(t, 3),
	}); err != nil {
		t.Fatalf("on ApplyIngest: %v", err)
	}
	driveDispatch(t, on)

	ordOf := seqOrdinals(t, keyID)
	rows := dispatchedWindowRows(t, pubkey)
	if len(rows) == 0 {
		t.Fatal("on dispatch published nothing for the new signatures")
	}
	for _, r := range rows {
		for _, seq := range r.windowEndSeqs {
			if ord := ordOf[seq]; ord <= 10 {
				t.Errorf("published a window ending at ordinal %d (≤10) — the pre-off history was re-emitted", ord)
			}
		}
	}
	if _, wm, _, _ := keyRow(t, pubkey); wm != 13 {
		t.Fatalf("watermark after on = %d, want 13 (dispatcher advanced it over the new delta)", wm)
	}
}

func seqOrdinals(t *testing.T, keyID int64) map[int64]int {
	t.Helper()
	rows, err := pool.Query(context.Background(),
		`SELECT ingest_seq FROM bn.signatures WHERE key_id=$1 ORDER BY ingest_seq`, keyID)
	if err != nil {
		t.Fatalf("query ordinals: %v", err)
	}
	defer rows.Close()
	out := map[int64]int{}
	i := 0
	for rows.Next() {
		var seq int64
		if err := rows.Scan(&seq); err != nil {
			t.Fatalf("scan seq: %v", err)
		}
		i++
		out[seq] = i
	}
	if err := rows.Err(); err != nil {
		t.Fatalf("iterate ordinals: %v", err)
	}
	return out
}
