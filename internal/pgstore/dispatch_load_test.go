package pgstore_test

import (
	"context"
	"testing"

	"bn/internal/pgstore"
	v1 "bn/schemas/gen/go/biased_nonces/v1"
)

func TestLoadDispatchAxesAndRelease(t *testing.T) {
	resetSigsAndKeys(t)
	truncatePending(t)
	s := newBareStore()
	ctx := context.Background()

	if _, err := pool.Exec(ctx,
		`INSERT INTO bn.sources (source, normalized) VALUES ('s1', false) ON CONFLICT (source) DO NOTHING`); err != nil {
		t.Fatalf("register source s1: %v", err)
	}

	pk := []byte("pk-load")
	keyID, err := s.GetOrCreateKeyID(ctx, pk, v1.Curve_CURVE_SECP256K1, v1.Algo_ALGO_ECDSA)
	if err != nil {
		t.Fatalf("GetOrCreateKeyID: %v", err)
	}
	seedAxisRow(t, pk, "s1", 10, 4)
	if _, err := pool.Exec(ctx,
		"UPDATE bn.keys SET dispatched_through_seq=400 WHERE pubkey=$1 AND source=$2", pk, "s1"); err != nil {
		t.Fatalf("set cursor: %v", err)
	}
	seedPending(t, keyID, "s1")
	const cid = "11111111-1111-1111-1111-111111111111"
	leaseWith(t, keyID, "s1", cid)

	axes, orphans, err := s.LoadDispatchAxes(ctx, []pgstore.ClaimedAxis{{KeyID: keyID, Source: "s1", ClaimID: cid}})
	if err != nil {
		t.Fatalf("LoadDispatchAxes: %v", err)
	}
	if len(orphans) != 0 {
		t.Fatalf("healthy axis reported %d orphans, want 0", len(orphans))
	}
	if len(axes) != 1 {
		t.Fatalf("loaded %d axes, want 1", len(axes))
	}
	a := axes[0]
	if a.KeyID != keyID || a.Source != "s1" || a.ClaimID != cid {
		t.Fatalf("axis identity wrong: %+v", a)
	}
	if a.Count != 10 || a.LastScheduled != 4 || a.DispatchedSeq != 400 {
		t.Fatalf("axis state = count %d last %d seq %d, want 10/4/400", a.Count, a.LastScheduled, a.DispatchedSeq)
	}
	if a.Curve != v1.Curve_CURVE_SECP256K1 || a.Algo != v1.Algo_ALGO_ECDSA {
		t.Fatalf("axis curve/algo = %v/%v, want SECP256K1/ECDSA", a.Curve, a.Algo)
	}
	if string(a.Pubkey) != string(pk) {
		t.Fatalf("axis pubkey = %x, want %x", a.Pubkey, pk)
	}

	if err := s.ReleaseScheduleLeases(ctx, []pgstore.ClaimedAxis{{KeyID: keyID, Source: "s1", ClaimID: cid}}); err != nil {
		t.Fatalf("ReleaseScheduleLeases: %v", err)
	}
	if !pendingExists(t, keyID, "s1") {
		t.Fatalf("release deleted the row (should keep it for re-claim)")
	}
	if leased(t, keyID, "s1") {
		t.Fatalf("lease not cleared after release")
	}

	pk2 := []byte("pk-load-unreconciled")
	k2, err := s.GetOrCreateKeyID(ctx, pk2, v1.Curve_CURVE_SECP256K1, v1.Algo_ALGO_ECDSA)
	if err != nil {
		t.Fatalf("GetOrCreateKeyID pk2: %v", err)
	}
	seedAxisRow(t, pk2, "s1", 5, 3)
	seedPending(t, k2, "s1")
	leaseWith(t, k2, "s1", "22222222-2222-2222-2222-222222222222")
	if _, _, err := s.LoadDispatchAxes(ctx,
		[]pgstore.ClaimedAxis{{KeyID: k2, Source: "s1", ClaimID: "22222222-2222-2222-2222-222222222222"}}); err == nil {
		t.Fatal("expected fail-loud on an unreconciled cursor (dispatched=0, last_scheduled>0), got nil")
	}

	axes3, orphans3, err := s.LoadDispatchAxes(ctx,
		[]pgstore.ClaimedAxis{{KeyID: 999999, Source: "nope", ClaimID: "33333333-3333-3333-3333-333333333333"}})
	if err != nil {
		t.Fatalf("orphan axis must not error, got %v", err)
	}
	if len(axes3) != 0 {
		t.Fatalf("orphan-only batch loaded %d axes, want 0", len(axes3))
	}
	if len(orphans3) != 1 || orphans3[0].KeyID != 999999 || orphans3[0].Source != "nope" ||
		orphans3[0].ClaimID != "33333333-3333-3333-3333-333333333333" {
		t.Fatalf("orphans = %+v, want one {999999 nope 3333...}", orphans3)
	}
}

func TestDeleteOrphanAxes(t *testing.T) {
	truncatePending(t)
	s := newBareStore()
	ctx := context.Background()

	const source = "s-orphan"
	const kMine, cidMine = int64(700001), "44444444-4444-4444-4444-444444444444"
	seedPending(t, kMine, source)
	leaseWith(t, kMine, source, cidMine)
	const kPeer, cidStale, cidPeer = int64(700002), "55555555-5555-5555-5555-555555555555", "66666666-6666-6666-6666-666666666666"
	seedPending(t, kPeer, source)
	leaseWith(t, kPeer, source, cidPeer)

	deleted, err := s.DeleteOrphanAxes(ctx, []pgstore.ClaimedAxis{
		{KeyID: kMine, Source: source, ClaimID: cidMine},
		{KeyID: kPeer, Source: source, ClaimID: cidStale},
	})
	if err != nil {
		t.Fatalf("DeleteOrphanAxes: %v", err)
	}
	if len(deleted) != 1 || deleted[0].KeyID != kMine || deleted[0].Source != source || deleted[0].ClaimID != cidMine {
		t.Fatalf("deleted = %+v, want one {%d %q %s}", deleted, kMine, source, cidMine)
	}
	if pendingExists(t, kMine, source) {
		t.Fatalf("our orphan row was not deleted")
	}
	if !pendingExists(t, kPeer, source) {
		t.Fatalf("peer-held row was deleted (CAS should have missed on the stale claim_id)")
	}
}
