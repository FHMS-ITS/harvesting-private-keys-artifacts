package pgstore_test

import (
	"bytes"
	"context"
	"testing"
	"time"

	"bn/internal/pgstore"
	"bn/internal/reuse"
	"bn/internal/testsig"
	v1 "bn/schemas/gen/go/biased_nonces/v1"
)

func TestDrainBlocksOnConcurrentMemberBreak(t *testing.T) {
	resetSigsAndKeys(t)
	s := newBareStore()
	ctx := context.Background()

	const dK, dJ, kShared = 0x5C, 0x5D, 0x5151
	kSig := testsig.ECDSANonceKey(t, dK, kShared, 401)
	jSig := testsig.ECDSANonceKey(t, dJ, kShared, 403)
	if !bytes.Equal(kSig.Sig.R, jSig.Sig.R) {
		t.Fatal("setup: K and J must share the nonce ⇒ same r")
	}
	pubK, pubJ := kSig.Pubkey, jSig.Pubkey
	keyK, err := s.GetOrCreateKeyID(ctx, pubK, secp, v1.Algo_ALGO_ECDSA)
	if err != nil {
		t.Fatalf("GetOrCreateKeyID K: %v", err)
	}
	keyJ, err := s.GetOrCreateKeyID(ctx, pubJ, secp, v1.Algo_ALGO_ECDSA)
	if err != nil {
		t.Fatalf("GetOrCreateKeyID J: %v", err)
	}
	ingestECDSA(t, s, pubK, keyK, kSig.Sig, 1)
	ingestECDSA(t, s, pubJ, keyJ, jSig.Sig, 2)

	connA, err := pool.Acquire(ctx)
	if err != nil {
		t.Fatalf("acquire A: %v", err)
	}
	defer connA.Release()
	txA, err := connA.Begin(ctx)
	if err != nil {
		t.Fatalf("begin A: %v", err)
	}
	defer txA.Rollback(ctx)
	if _, err := txA.Exec(ctx,
		`UPDATE bn.keys SET status = 2, recovered_private_key = $2, updated_at = now()
		 WHERE pubkey = $1 AND status = 1`, pubK, kSig.Priv); err != nil {
		t.Fatalf("A break K: %v", err)
	}

	type result struct {
		tr  pgstore.ReuseTransitions
		err error
	}
	done := make(chan result, 1)
	go func() {
		_, tr, err := reuse.DrainPending(ctx, s, testSolver(), pgstore.NewReuseSolveMemo())
		done <- result{tr, err}
	}()

	select {
	case r := <-done:
		t.Fatalf("drain completed while the concurrent break was uncommitted (tr=%v, err=%v) — it did not block on the claimed point's member lock (the write-skew is open)", r.tr, r.err)
	case <-time.After(1500 * time.Millisecond):
	}

	if err := txA.Commit(ctx); err != nil {
		t.Fatalf("A commit: %v", err)
	}

	select {
	case r := <-done:
		if r.err != nil {
			t.Fatalf("drain after unblock: %v", r.err)
		}
		if r.tr[pgstore.CauseSharedNonce] != 1 {
			t.Fatalf("drain transitions = %v, want J levered off the just-broken K (one shared-nonce recovery)", r.tr)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("drain did not complete after the break committed")
	}

	if st, priv := keyStatusPriv(t, pubJ); st != 2 || !bytes.Equal(priv, jSig.Priv) {
		t.Fatalf("J after drain = (status %d, priv %x), want (2 BROKEN, %x) — levered off K, not lost to the write-skew", st, priv, jSig.Priv)
	}
	if rows := pendingReuseRows(t); len(rows) != 0 {
		t.Fatalf("pending_reuse after drain = %d, want 0", len(rows))
	}
}
