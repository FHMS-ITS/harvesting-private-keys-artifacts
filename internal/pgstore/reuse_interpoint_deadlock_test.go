package pgstore_test

import (
	"bytes"
	"context"
	"testing"

	"bn/internal/pgstore"
	"bn/internal/reuse"
	"bn/internal/testsig"
	v1 "bn/schemas/gen/go/biased_nonces/v1"
)

func TestDrainPendingConcurrentNoInterPointDeadlock(t *testing.T) {
	resetSigsAndKeys(t)
	s := newBareStore()
	ctx := context.Background()

	const d1, d2 = int64(0x0111), int64(0x0222)
	const k1, k2, k3 = int64(0x51111), int64(0x52222), int64(0x53333)

	first1 := testsig.ECDSANonceKey(t, d1, k1, 71)
	first2 := testsig.ECDSANonceKey(t, d2, k1, 74)
	pub1, priv1 := first1.Pubkey, first1.Priv
	pub2, priv2 := first2.Pubkey, first2.Priv

	keyID1, err := s.GetOrCreateKeyID(ctx, pub1, secp, v1.Algo_ALGO_ECDSA)
	if err != nil {
		t.Fatalf("GetOrCreateKeyID d1: %v", err)
	}
	keyID2, err := s.GetOrCreateKeyID(ctx, pub2, secp, v1.Algo_ALGO_ECDSA)
	if err != nil {
		t.Fatalf("GetOrCreateKeyID d2: %v", err)
	}

	seq := int64(1)
	ing := func(d, k, msg int64, pub []byte, keyID int64) {
		sg := testsig.ECDSANonceKey(t, d, k, msg)
		ingestECDSA(t, s, pub, keyID, sg.Sig, seq)
		seq++
	}
	ing(d1, k1, 71, pub1, keyID1)
	ing(d1, k1, 72, pub1, keyID1)
	ing(d1, k1, 73, pub1, keyID1)
	ing(d1, k2, 81, pub1, keyID1)
	ing(d1, k3, 91, pub1, keyID1)
	ing(d2, k1, 74, pub2, keyID2)
	ing(d2, k2, 82, pub2, keyID2)
	ing(d2, k2, 83, pub2, keyID2)
	ing(d2, k3, 92, pub2, keyID2)

	if rows := pendingReuseRows(t); len(rows) != 3 {
		t.Fatalf("pending_reuse = %d, want 3 (the shared nonces k1, k2, k3)", len(rows))
	}

	memo := pgstore.NewReuseSolveMemo()
	totalDeadlocks := 0
	for i := 0; ; i++ {
		if i >= 50 {
			t.Fatalf("component did not drain in 50 cycles (%d still pending, %d deadlocks) — relief not converging",
				len(pendingReuseRows(t)), totalDeadlocks)
		}
		_, _, _, dl, err := reuse.DrainPendingConcurrent(ctx, s, testSolver(), 8, memo)
		if err != nil {
			t.Fatalf("DrainPendingConcurrent inter-point (cycle %d): %v", i, err)
		}
		totalDeadlocks += dl
		if len(pendingReuseRows(t)) == 0 {
			break
		}
	}
	t.Logf("converged; total swallowed concurrent-write deadlocks across cycles = %d", totalDeadlocks)
	if st, priv := keyStatusPriv(t, pub1); st != 2 || !bytes.Equal(priv, priv1) {
		t.Fatalf("key d1 = (status %d, priv %x), want (2 BROKEN, %x)", st, priv, priv1)
	}
	if st, priv := keyStatusPriv(t, pub2); st != 2 || !bytes.Equal(priv, priv2) {
		t.Fatalf("key d2 = (status %d, priv %x), want (2 BROKEN, %x)", st, priv, priv2)
	}
}
