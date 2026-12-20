package pgstore_test

import (
	"context"
	"testing"

	"bn/internal/pgstore"
	v1 "bn/schemas/gen/go/biased_nonces/v1"
)

func seedSigsForBackfill(t *testing.T, s *pgstore.Store, pubkey []byte, source string, seqs []int64) {
	t.Helper()
	keyID, err := s.GetOrCreateKeyID(context.Background(), pubkey, v1.Curve_CURVE_SECP256K1, v1.Algo_ALGO_ECDSA)
	if err != nil {
		t.Fatalf("GetOrCreateKeyID: %v", err)
	}
	for i, seq := range seqs {
		b := append(append([]byte(source), '#'), byte(i))
		seedSig(t, keyID, b, b, b, source, seq)
	}
}

func seedAxisRow(t *testing.T, pubkey []byte, source string, count, lastScheduled int64) {
	t.Helper()
	if _, err := pool.Exec(context.Background(),
		`INSERT INTO bn.keys (pubkey, source, curve, algo, signature_count, last_scheduled_signature_count, status, dispatched_through_seq)
		 VALUES ($1,$2,1,1,$3,$4,1,0)`,
		pubkey, source, count, lastScheduled); err != nil {
		t.Fatalf("seedAxisRow: %v", err)
	}
}

func dispatchCursorOf(t *testing.T, pubkey []byte, source string) int64 {
	t.Helper()
	var seq int64
	if err := pool.QueryRow(context.Background(),
		"SELECT dispatched_through_seq FROM bn.keys WHERE pubkey=$1 AND source=$2", pubkey, source).Scan(&seq); err != nil {
		t.Fatalf("read dispatched_through_seq: %v", err)
	}
	return seq
}

func TestBackfillDispatchCursorReconcilesSeqToOrdinal(t *testing.T) {
	resetSigsAndKeys(t)
	s := newBareStore()
	ctx := context.Background()

	pkA := []byte("pk-backfill-A")
	seedSigsForBackfill(t, s, pkA, "s1", []int64{10, 20, 30, 40, 50})
	seedAxisRow(t, pkA, "s1", 5, 3)

	pkB := []byte("pk-backfill-B")
	seedSigsForBackfill(t, s, pkB, "s1", []int64{10, 30, 50})
	seedSigsForBackfill(t, s, pkB, "s2", []int64{20, 40})
	seedAxisRow(t, pkB, "@pooled", 5, 2)

	pkC := []byte("pk-backfill-C")
	seedSigsForBackfill(t, s, pkC, "s1", []int64{10, 20})
	seedAxisRow(t, pkC, "s1", 2, 0)

	pkD := []byte("pk-backfill-D")
	seedSigsForBackfill(t, s, pkD, "s1", []int64{10, 30})
	seedSigsForBackfill(t, s, pkD, "s2", []int64{20})
	seedAxisRow(t, pkD, "s1", 2, 2)

	n, err := s.BackfillDispatchCursor(ctx, 0, 1<<62)
	if err != nil {
		t.Fatalf("BackfillDispatchCursor: %v", err)
	}
	if n != 3 {
		t.Fatalf("reconciled %d axes, want 3 (A per-source + B @pooled + D per-source; C is never-scheduled)", n)
	}
	if got := dispatchCursorOf(t, pkD, "s1"); got != 30 {
		t.Fatalf("D per-source s1 dispatched_through_seq = %d, want 30 (s1 ordinal 2, not the merged ordinal-2 seq 20)", got)
	}
	if got := dispatchCursorOf(t, pkA, "s1"); got != 30 {
		t.Fatalf("A dispatched_through_seq = %d, want 30 (ordinal 3, not the newest 50)", got)
	}
	if got := dispatchCursorOf(t, pkB, "@pooled"); got != 20 {
		t.Fatalf("B @pooled dispatched_through_seq = %d, want 20 (merged ordinal 2)", got)
	}
	if got := dispatchCursorOf(t, pkC, "s1"); got != 0 {
		t.Fatalf("C dispatched_through_seq = %d, want 0 (never scheduled, untouched)", got)
	}

	n2, err := s.BackfillDispatchCursor(ctx, 0, 1<<62)
	if err != nil {
		t.Fatalf("BackfillDispatchCursor re-run: %v", err)
	}
	if n2 != 0 {
		t.Fatalf("re-run reconciled %d axes, want 0 (idempotent)", n2)
	}
	if got := dispatchCursorOf(t, pkA, "s1"); got != 30 {
		t.Fatalf("A dispatched_through_seq moved on re-run: %d, want 30", got)
	}
}
