package pgstore_test

import (
	"bytes"
	"context"
	"fmt"
	"testing"

	"bn/internal/pgstore"
	"bn/internal/reuse"
	"bn/internal/testsig"
	v1 "bn/schemas/gen/go/biased_nonces/v1"
)

func groupSpySolver(maxGroups, invocations *int) pgstore.ComponentSolveFunc {
	base := testSolver()
	return func(m []pgstore.ReuseMember) ([]pgstore.NonceReuseFinding, []pgstore.SharedNonceRecovery, int, error) {
		*invocations++
		groups := map[string]struct{}{}
		for _, mm := range m {
			groups[fmt.Sprintf("%d/%x", mm.Curve, mm.R)] = struct{}{}
		}
		if len(groups) > *maxGroups {
			*maxGroups = len(groups)
		}
		return base(m)
	}
}

func nonceReuseRow(t *testing.T, curve int16, r []byte) (memberCount, distinctKeys int, kind int16) {
	t.Helper()
	if err := pool.QueryRow(context.Background(),
		`SELECT member_count, distinct_key_count, kind FROM bn.nonce_reuse WHERE curve=$1 AND r=$2`,
		curve, r).Scan(&memberCount, &distinctKeys, &kind); err != nil {
		t.Fatalf("read nonce_reuse (curve=%d r=%x): %v", curve, r, err)
	}
	return memberCount, distinctKeys, kind
}

func TestProcessNextPendingReuseIntraKeyEarlyBreakSkipsFullWalk(t *testing.T) {
	resetSigsAndKeys(t)
	s := newBareStore()
	ctx := context.Background()

	const d = 0xC0FFEE
	nonces := []int64{0x71, 0x72, 0x73}
	var pubkey, priv []byte
	var keyID int64
	rvals := make([][]byte, 0, len(nonces))
	seq := int64(1)
	for i, k := range nonces {
		s1 := testsig.ECDSANonceKey(t, d, k, int64(100+2*i))
		s2 := testsig.ECDSANonceKey(t, d, k, int64(101+2*i))
		if !bytes.Equal(s1.Sig.R, s2.Sig.R) {
			t.Fatalf("setup: same key+nonce must give same r")
		}
		if pubkey == nil {
			pubkey, priv = s1.Pubkey, s1.Priv
			var err error
			if keyID, err = s.GetOrCreateKeyID(ctx, pubkey, secp, v1.Algo_ALGO_ECDSA); err != nil {
				t.Fatalf("GetOrCreateKeyID: %v", err)
			}
		}
		ingestECDSA(t, s, pubkey, keyID, s1.Sig, seq)
		seq++
		ingestECDSA(t, s, pubkey, keyID, s2.Sig, seq)
		seq++
		rvals = append(rvals, s1.Sig.R)
	}
	if rows := pendingReuseRows(t); len(rows) != 3 {
		t.Fatalf("pending_reuse = %d, want 3 (three reused nonces)", len(rows))
	}

	maxGroups, invocations := 0, 0
	drained, tr, err := reuse.DrainPending(ctx, s, groupSpySolver(&maxGroups, &invocations), pgstore.NewReuseSolveMemo())
	if err != nil {
		t.Fatalf("DrainPending: %v", err)
	}
	if drained != 3 {
		t.Fatalf("drained %d points, want 3", drained)
	}
	if maxGroups != 1 {
		t.Fatalf("max (curve,r) groups per solve = %d, want 1 (the early-break must not materialise the full component)", maxGroups)
	}
	if tr[pgstore.CauseDupNonce] != 1 || len(tr) != 1 {
		t.Fatalf("transitions = %v, want exactly {CauseDupNonce: 1}", tr)
	}
	if st, gotPriv := keyStatusPriv(t, pubkey); st != 2 || !bytes.Equal(gotPriv, priv) {
		t.Fatalf("K after drain = (status %d, priv %x), want (2 BROKEN, %x)", st, gotPriv, priv)
	}
	for _, r := range rvals {
		memberCount, distinctKeys, kind := nonceReuseRow(t, int16(secp), r)
		if kind != 1 || distinctKeys != 1 || memberCount != 2 {
			t.Fatalf("nonce_reuse(r=%x) = (kind %d, members %d, keys %d), want intra-key (kind 1, members 2, keys 1)",
				r, kind, memberCount, distinctKeys)
		}
	}
	if rows := pendingReuseRows(t); len(rows) != 0 {
		t.Fatalf("pending_reuse after drain = %d, want 0", len(rows))
	}
}

func TestProcessNextPendingReuseEarlyBreakStillLeversCrossKeyPartner(t *testing.T) {
	resetSigsAndKeys(t)
	s := newBareStore()
	ctx := context.Background()

	const dK, dJ = 0x4B, 0x4A
	const kN1, kN2 = 0x31, 0x32
	kn1a := testsig.ECDSANonceKey(t, dK, kN1, 51)
	kn1b := testsig.ECDSANonceKey(t, dK, kN1, 53)
	kn2 := testsig.ECDSANonceKey(t, dK, kN2, 55)
	jn2 := testsig.ECDSANonceKey(t, dJ, kN2, 57)
	if !bytes.Equal(kn2.Sig.R, jn2.Sig.R) {
		t.Fatalf("setup: K and J must share nonce n2 ⇒ same r")
	}
	if bytes.Equal(kn1a.Sig.R, kn2.Sig.R) {
		t.Fatalf("setup: n1 and n2 must be distinct nonces")
	}
	pubK, pubJ := kn1a.Pubkey, jn2.Pubkey
	keyK, err := s.GetOrCreateKeyID(ctx, pubK, secp, v1.Algo_ALGO_ECDSA)
	if err != nil {
		t.Fatalf("GetOrCreateKeyID K: %v", err)
	}
	keyJ, err := s.GetOrCreateKeyID(ctx, pubJ, secp, v1.Algo_ALGO_ECDSA)
	if err != nil {
		t.Fatalf("GetOrCreateKeyID J: %v", err)
	}

	ingestECDSA(t, s, pubK, keyK, kn2.Sig, 1)
	ingestECDSA(t, s, pubJ, keyJ, jn2.Sig, 2)
	if _, tr, err := reuse.DrainPending(ctx, s, testSolver(), pgstore.NewReuseSolveMemo()); err != nil {
		t.Fatalf("DrainPending #1: %v", err)
	} else if len(tr) != 0 {
		t.Fatalf("first drain recovered %v, want nothing (no lever yet)", tr)
	}
	if st, _ := keyStatusPriv(t, pubJ); st != 1 {
		t.Fatalf("J after empty drain = %d, want 1 (ACTIVE)", st)
	}

	ingestECDSA(t, s, pubK, keyK, kn1a.Sig, 3)
	ingestECDSA(t, s, pubK, keyK, kn1b.Sig, 4)

	drained, tr, err := reuse.DrainPending(ctx, s, testSolver(), pgstore.NewReuseSolveMemo())
	if err != nil {
		t.Fatalf("DrainPending #2: %v", err)
	}
	if drained != 2 {
		t.Fatalf("second drain processed %d points, want 2 (n1 early-break, then re-enqueued n2)", drained)
	}
	if tr[pgstore.CauseDupNonce] != 1 || tr[pgstore.CauseSharedNonce] != 1 {
		t.Fatalf("transitions = %v, want {CauseDupNonce:1 (K), CauseSharedNonce:1 (J levered)}", tr)
	}
	if st, priv := keyStatusPriv(t, pubK); st != 2 || !bytes.Equal(priv, kn1a.Priv) {
		t.Fatalf("K after drain = (status %d, priv %x), want (2 BROKEN, %x)", st, priv, kn1a.Priv)
	}
	if st, priv := keyStatusPriv(t, pubJ); st != 2 || !bytes.Equal(priv, jn2.Priv) {
		t.Fatalf("J after drain = (status %d, priv %x), want (2 BROKEN, %x) — levered off early-broken K", st, priv, jn2.Priv)
	}
	if rows := pendingReuseRows(t); len(rows) != 0 {
		t.Fatalf("pending_reuse after drain = %d, want 0", len(rows))
	}
}

func TestDrainPendingConcurrentNoDoubleSolve(t *testing.T) {
	resetSigsAndKeys(t)
	s := newBareStore()
	ctx := context.Background()

	const K = 40
	type keyed struct{ pubkey, priv []byte }
	keys := make([]keyed, K)
	seq := int64(1)
	for i := 0; i < K; i++ {
		d := int64(0x100 + i)
		k := int64(0x2000 + i)
		s1 := testsig.ECDSANonceKey(t, d, k, 71)
		s2 := testsig.ECDSANonceKey(t, d, k, 73)
		if !bytes.Equal(s1.Sig.R, s2.Sig.R) {
			t.Fatalf("setup: same key+nonce must give same r")
		}
		keyID, err := s.GetOrCreateKeyID(ctx, s1.Pubkey, secp, v1.Algo_ALGO_ECDSA)
		if err != nil {
			t.Fatalf("GetOrCreateKeyID %d: %v", i, err)
		}
		ingestECDSA(t, s, s1.Pubkey, keyID, s1.Sig, seq)
		seq++
		ingestECDSA(t, s, s1.Pubkey, keyID, s2.Sig, seq)
		seq++
		keys[i] = keyed{s1.Pubkey, s1.Priv}
	}
	if rows := pendingReuseRows(t); len(rows) != K {
		t.Fatalf("pending_reuse = %d, want %d", len(rows), K)
	}

	drained, tr, _, _, err := reuse.DrainPendingConcurrent(ctx, s, testSolver(), 8, pgstore.NewReuseSolveMemo())
	if err != nil {
		t.Fatalf("DrainPendingConcurrent: %v", err)
	}
	if drained != K {
		t.Fatalf("drained %d points, want %d", drained, K)
	}
	if tr[pgstore.CauseDupNonce] != K || len(tr) != 1 {
		t.Fatalf("transitions = %v, want exactly {CauseDupNonce: %d}", tr, K)
	}
	for i, kp := range keys {
		if st, priv := keyStatusPriv(t, kp.pubkey); st != 2 || !bytes.Equal(priv, kp.priv) {
			t.Fatalf("key %d after concurrent drain = (status %d, priv %x), want (2 BROKEN, %x)", i, st, priv, kp.priv)
		}
	}
	if rows := pendingReuseRows(t); len(rows) != 0 {
		t.Fatalf("pending_reuse after concurrent drain = %d, want 0", len(rows))
	}
}

func TestDrainSurfacesOversizedCycleSkip(t *testing.T) {
	resetSigsAndKeys(t)
	s := newBareStore()
	ctx := context.Background()

	const d1, d2 = 0x11, 0x22
	const k1, k2 = 0x3333, 0x4444
	a := testsig.ECDSANonceKey(t, d1, k1, 101)
	b := testsig.ECDSANonceKey(t, d2, k1, 102)
	c := testsig.ECDSANonceKey(t, d2, k2, 103)
	e := testsig.ECDSANonceKey(t, d1, k2, 104)
	pub1, pub2 := a.Pubkey, b.Pubkey
	key1, err := s.GetOrCreateKeyID(ctx, pub1, secp, v1.Algo_ALGO_ECDSA)
	if err != nil {
		t.Fatalf("GetOrCreateKeyID K1: %v", err)
	}
	key2, err := s.GetOrCreateKeyID(ctx, pub2, secp, v1.Algo_ALGO_ECDSA)
	if err != nil {
		t.Fatalf("GetOrCreateKeyID K2: %v", err)
	}
	ingestECDSA(t, s, pub1, key1, a.Sig, 1)
	ingestECDSA(t, s, pub2, key2, b.Sig, 2)
	ingestECDSA(t, s, pub2, key2, c.Sig, 3)
	ingestECDSA(t, s, pub1, key1, e.Sig, 4)

	cappedSolver := reuse.NewComponentSolver(2, reuse.InlineSeedBudget, discardLogger())
	_, tr, skips, _, err := reuse.DrainPendingConcurrent(ctx, s, cappedSolver, 1, pgstore.NewReuseSolveMemo())
	if err != nil {
		t.Fatalf("DrainPendingConcurrent: %v", err)
	}
	if len(tr) != 0 {
		t.Fatalf("transitions = %v, want none (the oversized cycle was skipped, not cracked)", tr)
	}
	if skips[int16(secp)] < 1 {
		t.Fatalf("skips = %v, want >=1 for secp256k1 (the oversized cycle skip must be surfaced)", skips)
	}
	if st, _ := keyStatusPriv(t, pub1); st != 1 {
		t.Fatalf("K1 status = %d, want 1 (ACTIVE — the cycle was skipped, nothing recovered)", st)
	}
}

func TestProcessNextPendingReuseOwnerAwareProbeRecoversBoth(t *testing.T) {
	resetSigsAndKeys(t)
	s := newBareStore()
	ctx := context.Background()

	const k = 0x5A5A
	kSig := testsig.ECDSANonceKey(t, 0x0A, k, 11)
	j1 := testsig.ECDSANonceKey(t, 0x0B, k, 13)
	j2 := testsig.ECDSANonceKey(t, 0x0B, k, 17)
	if !bytes.Equal(kSig.Sig.R, j1.Sig.R) || !bytes.Equal(kSig.Sig.R, j2.Sig.R) {
		t.Fatalf("setup: all three sign the same nonce ⇒ same r")
	}
	keyK, err := s.GetOrCreateKeyID(ctx, kSig.Pubkey, secp, v1.Algo_ALGO_ECDSA)
	if err != nil {
		t.Fatalf("GetOrCreateKeyID K: %v", err)
	}
	keyJ, err := s.GetOrCreateKeyID(ctx, j1.Pubkey, secp, v1.Algo_ALGO_ECDSA)
	if err != nil {
		t.Fatalf("GetOrCreateKeyID J: %v", err)
	}
	ingestECDSA(t, s, kSig.Pubkey, keyK, kSig.Sig, 1)
	ingestECDSA(t, s, j1.Pubkey, keyJ, j1.Sig, 2)
	ingestECDSA(t, s, j1.Pubkey, keyJ, j2.Sig, 3)

	drained, tr, err := reuse.DrainPending(ctx, s, testSolver(), pgstore.NewReuseSolveMemo())
	if err != nil {
		t.Fatalf("DrainPending: %v", err)
	}
	if drained < 1 {
		t.Fatalf("drained %d, want >=1", drained)
	}
	if tr[pgstore.CauseDupNonce] != 1 || tr[pgstore.CauseSharedNonce] != 1 {
		t.Fatalf("transitions = %v, want {CauseDupNonce:1, CauseSharedNonce:1} (J dup, K levered)", tr)
	}
	if st, priv := keyStatusPriv(t, j1.Pubkey); st != 2 || !bytes.Equal(priv, j1.Priv) {
		t.Fatalf("J after drain = (status %d, priv %x), want (2 BROKEN, %x)", st, priv, j1.Priv)
	}
	if st, priv := keyStatusPriv(t, kSig.Pubkey); st != 2 || !bytes.Equal(priv, kSig.Priv) {
		t.Fatalf("K after drain = (status %d, priv %x), want (2 BROKEN, %x) — levered off J, not lost", st, priv, kSig.Priv)
	}
	if rows := pendingReuseRows(t); len(rows) != 0 {
		t.Fatalf("pending_reuse after drain = %d, want 0", len(rows))
	}
}
