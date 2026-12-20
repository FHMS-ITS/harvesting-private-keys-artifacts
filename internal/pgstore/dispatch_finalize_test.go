package pgstore_test

import (
	"context"
	"testing"
	"time"

	"bn/internal/pgstore"
	v1 "bn/schemas/gen/go/biased_nonces/v1"
)

func leaseWith(t *testing.T, keyID int64, source, claimID string) {
	t.Helper()
	tag, err := pool.Exec(context.Background(),
		`UPDATE bn.pending_schedule SET claimed_at=now(), claim_id=$3::uuid WHERE key_id=$1 AND source=$2`,
		keyID, source, claimID)
	if err != nil {
		t.Fatalf("leaseWith: %v", err)
	}
	if tag.RowsAffected() != 1 {
		t.Fatalf("leaseWith key_id=%d source=%q affected %d rows, want 1", keyID, source, tag.RowsAffected())
	}
}

func pendingExists(t *testing.T, keyID int64, source string) bool {
	t.Helper()
	var n int
	if err := pool.QueryRow(context.Background(),
		"SELECT count(*) FROM bn.pending_schedule WHERE key_id=$1 AND source=$2", keyID, source).Scan(&n); err != nil {
		t.Fatalf("pendingExists: %v", err)
	}
	return n > 0
}

func leased(t *testing.T, keyID int64, source string) bool {
	t.Helper()
	var n int
	if err := pool.QueryRow(context.Background(),
		"SELECT count(*) FROM bn.pending_schedule WHERE key_id=$1 AND source=$2 AND claim_id IS NOT NULL",
		keyID, source).Scan(&n); err != nil {
		t.Fatalf("leased: %v", err)
	}
	return n > 0
}

func TestFinalizeDispatchAxesDeleteVsRelease(t *testing.T) {
	resetSigsAndKeys(t)
	truncatePending(t)
	s := newBareStore()
	ctx := context.Background()

	pkDone := []byte("pk-finalize-done")
	kDone, err := s.GetOrCreateKeyID(ctx, pkDone, v1.Curve_CURVE_SECP256K1, v1.Algo_ALGO_ECDSA)
	if err != nil {
		t.Fatalf("GetOrCreateKeyID done: %v", err)
	}
	seedAxisRow(t, pkDone, "s1", 5, 0)
	seedPending(t, kDone, "s1")
	const cDone = "11111111-1111-1111-1111-111111111111"
	leaseWith(t, kDone, "s1", cDone)

	pkNew := []byte("pk-finalize-new")
	kNew, err := s.GetOrCreateKeyID(ctx, pkNew, v1.Curve_CURVE_SECP256K1, v1.Algo_ALGO_ECDSA)
	if err != nil {
		t.Fatalf("GetOrCreateKeyID new: %v", err)
	}
	seedAxisRow(t, pkNew, "s1", 10, 0)
	seedPending(t, kNew, "s1")
	const cNew = "22222222-2222-2222-2222-222222222222"
	leaseWith(t, kNew, "s1", cNew)

	deleted, released, err := s.FinalizeDispatchAxes(ctx, []pgstore.DispatchFinal{
		{KeyID: kDone, Source: "s1", ClaimID: cDone, EndOrdinal: 5, EndSeq: 500},
		{KeyID: kNew, Source: "s1", ClaimID: cNew, EndOrdinal: 6, EndSeq: 600},
	})
	if err != nil {
		t.Fatalf("finalize: %v", err)
	}
	if deleted != 1 || released != 1 {
		t.Fatalf("finalize = (deleted=%d, released=%d), want (1,1)", deleted, released)
	}
	if pendingExists(t, kDone, "s1") {
		t.Fatalf("done axis claim not deleted")
	}
	assertDispatchCursor(t, pkDone, "s1", 5, 500)
	if !pendingExists(t, kNew, "s1") {
		t.Fatalf("new-sigs axis claim wrongly deleted (should be released)")
	}
	if leased(t, kNew, "s1") {
		t.Fatalf("new-sigs axis still leased after release")
	}
	assertDispatchCursor(t, pkNew, "s1", 6, 600)

	pkStolen := []byte("pk-finalize-stolen")
	kStolen, err := s.GetOrCreateKeyID(ctx, pkStolen, v1.Curve_CURVE_SECP256K1, v1.Algo_ALGO_ECDSA)
	if err != nil {
		t.Fatalf("GetOrCreateKeyID stolen: %v", err)
	}
	seedAxisRow(t, pkStolen, "s1", 5, 0)
	seedPending(t, kStolen, "s1")
	leaseWith(t, kStolen, "s1", "33333333-3333-3333-3333-333333333333")
	d2, r2, err := s.FinalizeDispatchAxes(ctx, []pgstore.DispatchFinal{
		{KeyID: kStolen, Source: "s1", ClaimID: "00000000-0000-0000-0000-000000000000", EndOrdinal: 5, EndSeq: 500},
	})
	if err != nil {
		t.Fatalf("finalize stolen: %v", err)
	}
	if d2 != 0 || r2 != 0 {
		t.Fatalf("stolen finalize = (deleted=%d, released=%d), want (0,0) — del/rel must stay lease-guarded", d2, r2)
	}
	if !pendingExists(t, kStolen, "s1") {
		t.Fatalf("stolen axis claim wrongly removed (del must stay lease-guarded)")
	}
	if leased(t, kStolen, "s1") == false {
		t.Fatalf("stolen axis's real lease wrongly cleared (rel must stay lease-guarded)")
	}
	assertDispatchCursor(t, pkStolen, "s1", 5, 500)

	pkClamp := []byte("pk-finalize-clamp")
	kClamp, err := s.GetOrCreateKeyID(ctx, pkClamp, v1.Curve_CURVE_SECP256K1, v1.Algo_ALGO_ECDSA)
	if err != nil {
		t.Fatalf("GetOrCreateKeyID clamp: %v", err)
	}
	seedAxisRow(t, pkClamp, "s1", 4, 0)
	seedPending(t, kClamp, "s1")
	const cClamp = "66666666-6666-6666-6666-666666666666"
	leaseWith(t, kClamp, "s1", cClamp)
	dC, rC, err := s.FinalizeDispatchAxes(ctx, []pgstore.DispatchFinal{
		{KeyID: kClamp, Source: "s1", ClaimID: cClamp, EndOrdinal: 5, EndSeq: 500},
	})
	if err != nil {
		t.Fatalf("finalize clamp: %v", err)
	}
	if dC != 1 || rC != 0 {
		t.Fatalf("clamp finalize = (deleted=%d, released=%d), want (1,0)", dC, rC)
	}
	assertDispatchCursor(t, pkClamp, "s1", 4, 500)
}

func TestFinalizeDispatchAxesHoldsKeyLockAcrossDecide(t *testing.T) {
	resetSigsAndKeys(t)
	truncatePending(t)
	s := newBareStore()
	ctx := context.Background()

	pk := []byte("pk-finalize-lockhold")
	kID, err := s.GetOrCreateKeyID(ctx, pk, v1.Curve_CURVE_SECP256K1, v1.Algo_ALGO_ECDSA)
	if err != nil {
		t.Fatalf("GetOrCreateKeyID: %v", err)
	}
	seedAxisRow(t, pk, "s1", 5, 0)
	seedPending(t, kID, "s1")
	const claim = "44444444-4444-4444-4444-444444444444"
	leaseWith(t, kID, "s1", claim)

	txB, err := pool.Begin(ctx)
	if err != nil {
		t.Fatalf("begin conn B: %v", err)
	}
	defer txB.Rollback(ctx)
	if _, err := txB.Exec(ctx, "SELECT 1 FROM bn.keys WHERE pubkey=$1 AND source=$2 FOR UPDATE", pk, "s1"); err != nil {
		t.Fatalf("conn B lock: %v", err)
	}

	type res struct {
		deleted, released int64
		err               error
	}
	done := make(chan res, 1)
	go func() {
		d, r, err := s.FinalizeDispatchAxes(ctx, []pgstore.DispatchFinal{
			{KeyID: kID, Source: "s1", ClaimID: claim, EndOrdinal: 5, EndSeq: 500},
		})
		done <- res{d, r, err}
	}()

	select {
	case r := <-done:
		t.Fatalf("finalize did not block on the held key lock (returned deleted=%d released=%d err=%v) — FOR UPDATE not acquired?", r.deleted, r.released, r.err)
	case <-time.After(500 * time.Millisecond):
	}

	if _, err := txB.Exec(ctx, "UPDATE bn.keys SET signature_count=10 WHERE pubkey=$1 AND source=$2", pk, "s1"); err != nil {
		t.Fatalf("conn B bump: %v", err)
	}
	if err := txB.Commit(ctx); err != nil {
		t.Fatalf("conn B commit: %v", err)
	}

	select {
	case r := <-done:
		if r.err != nil {
			t.Fatalf("finalize: %v", r.err)
		}
		if r.deleted != 0 || r.released != 1 {
			t.Fatalf("finalize under interleave = (deleted=%d, released=%d), want (0,1) — a delete would DROP windows (5,10]", r.deleted, r.released)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("finalize did not complete after the key lock was released")
	}
	if !pendingExists(t, kID, "s1") {
		t.Fatalf("axis wrongly deleted under interleave — windows (5,10] dropped")
	}
	if leased(t, kID, "s1") {
		t.Fatalf("axis still leased after release")
	}
	assertDispatchCursor(t, pk, "s1", 5, 500)
}

func TestFinalizeNoWorkAxesAdvancesCursorAndDeletes(t *testing.T) {
	resetSigsAndKeys(t)
	truncatePending(t)
	s := newBareStore()
	ctx := context.Background()

	pk := []byte("pk-nowork")
	kID, err := s.GetOrCreateKeyID(ctx, pk, v1.Curve_CURVE_SECP256K1, v1.Algo_ALGO_ECDSA)
	if err != nil {
		t.Fatalf("GetOrCreateKeyID: %v", err)
	}
	sigs := seedSourceSigs(t, kID, "s1", 5)
	tip := sigs[len(sigs)-1].IngestSeq
	seedAxisRow(t, pk, "s1", 5, 0)
	seedPending(t, kID, "s1")
	const claim = "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa"
	leaseWith(t, kID, "s1", claim)

	deleted, err := s.FinalizeNoWorkAxes(ctx, []pgstore.ClaimedAxis{{KeyID: kID, Source: "s1", ClaimID: claim}})
	if err != nil {
		t.Fatalf("FinalizeNoWorkAxes: %v", err)
	}
	if deleted != 1 {
		t.Fatalf("FinalizeNoWorkAxes deleted %d, want 1", deleted)
	}
	if pendingExists(t, kID, "s1") {
		t.Fatalf("no-work axis claim not deleted")
	}
	assertDispatchCursor(t, pk, "s1", 5, tip)

	pkStolen := []byte("pk-nowork-stolen")
	kStolen, err := s.GetOrCreateKeyID(ctx, pkStolen, v1.Curve_CURVE_SECP256K1, v1.Algo_ALGO_ECDSA)
	if err != nil {
		t.Fatalf("GetOrCreateKeyID stolen: %v", err)
	}
	stolenSigs := seedSourceSigs(t, kStolen, "s1", 3)
	stolenTip := stolenSigs[len(stolenSigs)-1].IngestSeq
	seedAxisRow(t, pkStolen, "s1", 3, 0)
	seedPending(t, kStolen, "s1")
	leaseWith(t, kStolen, "s1", "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb")
	d2, err := s.FinalizeNoWorkAxes(ctx, []pgstore.ClaimedAxis{
		{KeyID: kStolen, Source: "s1", ClaimID: "00000000-0000-0000-0000-000000000000"},
	})
	if err != nil {
		t.Fatalf("FinalizeNoWorkAxes stolen: %v", err)
	}
	if d2 != 0 {
		t.Fatalf("stolen FinalizeNoWorkAxes deleted %d, want 0 — del must stay lease-guarded", d2)
	}
	if !pendingExists(t, kStolen, "s1") {
		t.Fatalf("stolen no-work axis claim wrongly removed")
	}
	assertDispatchCursor(t, pkStolen, "s1", 3, stolenTip)
}

func TestFinalizeNoWorkAxesHoldsKeyLockAcrossJump(t *testing.T) {
	resetSigsAndKeys(t)
	truncatePending(t)
	s := newBareStore()
	ctx := context.Background()

	pk := []byte("pk-nowork-lockhold")
	kID, err := s.GetOrCreateKeyID(ctx, pk, v1.Curve_CURVE_SECP256K1, v1.Algo_ALGO_ECDSA)
	if err != nil {
		t.Fatalf("GetOrCreateKeyID: %v", err)
	}
	sigs := seedSourceSigs(t, kID, "s1", 5)
	tip := sigs[len(sigs)-1].IngestSeq
	seedAxisRow(t, pk, "s1", 5, 0)
	seedPending(t, kID, "s1")
	const claim = "55555555-5555-5555-5555-555555555555"
	leaseWith(t, kID, "s1", claim)

	txB, err := pool.Begin(ctx)
	if err != nil {
		t.Fatalf("begin conn B: %v", err)
	}
	defer txB.Rollback(ctx)
	if _, err := txB.Exec(ctx, "SELECT 1 FROM bn.keys WHERE pubkey=$1 AND source=$2 FOR UPDATE", pk, "s1"); err != nil {
		t.Fatalf("conn B lock: %v", err)
	}

	type res struct {
		deleted int64
		err     error
	}
	done := make(chan res, 1)
	go func() {
		d, err := s.FinalizeNoWorkAxes(ctx, []pgstore.ClaimedAxis{{KeyID: kID, Source: "s1", ClaimID: claim}})
		done <- res{d, err}
	}()

	select {
	case r := <-done:
		t.Fatalf("no-work finalize did not block on the held key lock (deleted=%d err=%v) — FOR UPDATE not acquired?", r.deleted, r.err)
	case <-time.After(500 * time.Millisecond):
	}

	if _, err := txB.Exec(ctx, "UPDATE bn.keys SET signature_count=10 WHERE pubkey=$1 AND source=$2", pk, "s1"); err != nil {
		t.Fatalf("conn B bump: %v", err)
	}
	if err := txB.Commit(ctx); err != nil {
		t.Fatalf("conn B commit: %v", err)
	}

	select {
	case r := <-done:
		if r.err != nil {
			t.Fatalf("FinalizeNoWorkAxes: %v", r.err)
		}
		if r.deleted != 1 {
			t.Fatalf("no-work finalize deleted=%d, want 1", r.deleted)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("no-work finalize did not complete after the key lock was released")
	}
	if pendingExists(t, kID, "s1") {
		t.Fatalf("no-work axis claim not deleted")
	}
	assertDispatchCursor(t, pk, "s1", 10, tip)
}
