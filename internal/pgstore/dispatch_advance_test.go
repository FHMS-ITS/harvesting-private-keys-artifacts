package pgstore_test

import (
	"context"
	"testing"
	"time"

	"bn/internal/pgstore"
	v1 "bn/schemas/gen/go/biased_nonces/v1"
)

func assertDispatchCursor(t *testing.T, pubkey []byte, source string, wantOrd, wantSeq int64) {
	t.Helper()
	var ord, seq int64
	if err := pool.QueryRow(context.Background(),
		"SELECT last_scheduled_signature_count, dispatched_through_seq FROM bn.keys WHERE pubkey=$1 AND source=$2",
		pubkey, source).Scan(&ord, &seq); err != nil {
		t.Fatalf("read cursor: %v", err)
	}
	if ord != wantOrd || seq != wantSeq {
		t.Fatalf("cursor = (%d,%d), want (%d,%d)", ord, seq, wantOrd, wantSeq)
	}
}

func TestAdvanceDispatchCursorsMonotonicClaimIndependent(t *testing.T) {
	resetSigsAndKeys(t)
	truncatePending(t)
	s := newBareStore()
	ctx := context.Background()

	pk := []byte("pk-advance")
	keyID, err := s.GetOrCreateKeyID(ctx, pk, v1.Curve_CURVE_SECP256K1, v1.Algo_ALGO_ECDSA)
	if err != nil {
		t.Fatalf("GetOrCreateKeyID: %v", err)
	}
	seedAxisRow(t, pk, "s1", 10, 0)
	seedPending(t, keyID, "s1")

	claimed, err := s.ClaimScheduleBatch(ctx, int(keyID%64), 1, 30*time.Second)
	if err != nil || len(claimed) != 1 {
		t.Fatalf("claim: %v (n=%d)", err, len(claimed))
	}
	claimID := claimed[0].ClaimID

	if err := s.AdvanceDispatchCursors(ctx, []pgstore.DispatchAdvance{
		{KeyID: keyID, Source: "s1", ClaimID: claimID, EndOrdinal: 5, EndSeq: 500},
	}); err != nil {
		t.Fatalf("advance: %v", err)
	}
	assertDispatchCursor(t, pk, "s1", 5, 500)

	if err := s.AdvanceDispatchCursors(ctx, []pgstore.DispatchAdvance{
		{KeyID: keyID, Source: "s1", ClaimID: "00000000-0000-0000-0000-000000000000", EndOrdinal: 9, EndSeq: 900},
	}); err != nil {
		t.Fatalf("advance stale claim: %v", err)
	}
	assertDispatchCursor(t, pk, "s1", 9, 900)

	if err := s.AdvanceDispatchCursors(ctx, []pgstore.DispatchAdvance{
		{KeyID: keyID, Source: "s1", ClaimID: claimID, EndOrdinal: 3, EndSeq: 300},
	}); err != nil {
		t.Fatalf("advance lower: %v", err)
	}
	assertDispatchCursor(t, pk, "s1", 9, 900)

	if err := s.AdvanceDispatchCursors(ctx, []pgstore.DispatchAdvance{
		{KeyID: 999999999, Source: "s1", ClaimID: claimID, EndOrdinal: 1, EndSeq: 1},
	}); err == nil {
		t.Fatal("advance of a missing bn.keys row must fail loud, got nil error")
	}
}
