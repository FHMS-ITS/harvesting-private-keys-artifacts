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

func ckmKey(r []byte) string { return fmt.Sprintf("%d/%x", int16(secp), r) }

func mustExec(t *testing.T, sql string, args ...any) {
	t.Helper()
	if _, err := pool.Exec(context.Background(), sql, args...); err != nil {
		t.Fatalf("exec fixture: %v\nSQL: %s", err, sql)
	}
}

func crossKeyMemberRows(t *testing.T, pubkey []byte) map[string]bool {
	t.Helper()
	rows, err := pool.Query(context.Background(),
		`SELECT curve, r FROM bn.cross_key_member WHERE pubkey=$1`, pubkey)
	if err != nil {
		t.Fatalf("query cross_key_member (pubkey=%x): %v", pubkey, err)
	}
	defer rows.Close()
	out := map[string]bool{}
	for rows.Next() {
		var c int16
		var r []byte
		if err := rows.Scan(&c, &r); err != nil {
			t.Fatalf("scan cross_key_member: %v", err)
		}
		out[fmt.Sprintf("%d/%x", c, r)] = true
	}
	if err := rows.Err(); err != nil {
		t.Fatalf("iterate cross_key_member: %v", err)
	}
	return out
}

func TestCrossKeyMemberPopulation(t *testing.T) {
	resetSigsAndKeys(t)
	s := newBareStore()
	ctx := context.Background()

	const dK, dJ, dL = 0x1A, 0x1B, 0x1C
	const nShared, nIntra = 0x61, 0x62
	kN := testsig.ECDSANonceKey(t, dK, nShared, 201)
	jN := testsig.ECDSANonceKey(t, dJ, nShared, 203)
	lM1 := testsig.ECDSANonceKey(t, dL, nIntra, 205)
	lM2 := testsig.ECDSANonceKey(t, dL, nIntra, 207)
	if !bytes.Equal(kN.Sig.R, jN.Sig.R) {
		t.Fatal("setup: K and J must share the nonce ⇒ same r")
	}
	if !bytes.Equal(lM1.Sig.R, lM2.Sig.R) {
		t.Fatal("setup: L's two signatures must share the nonce ⇒ same r")
	}
	pubK, pubJ, pubL := kN.Pubkey, jN.Pubkey, lM1.Pubkey
	keyK, err := s.GetOrCreateKeyID(ctx, pubK, secp, v1.Algo_ALGO_ECDSA)
	if err != nil {
		t.Fatalf("GetOrCreateKeyID K: %v", err)
	}
	keyJ, err := s.GetOrCreateKeyID(ctx, pubJ, secp, v1.Algo_ALGO_ECDSA)
	if err != nil {
		t.Fatalf("GetOrCreateKeyID J: %v", err)
	}
	keyL, err := s.GetOrCreateKeyID(ctx, pubL, secp, v1.Algo_ALGO_ECDSA)
	if err != nil {
		t.Fatalf("GetOrCreateKeyID L: %v", err)
	}
	ingestECDSA(t, s, pubK, keyK, kN.Sig, 1)
	ingestECDSA(t, s, pubJ, keyJ, jN.Sig, 2)
	ingestECDSA(t, s, pubL, keyL, lM1.Sig, 3)
	ingestECDSA(t, s, pubL, keyL, lM2.Sig, 4)

	if got := crossKeyMemberRows(t, pubJ); !got[ckmKey(jN.Sig.R)] {
		t.Fatalf("newcomer J not indexed @ingest: cross_key_member(J)=%v, want the shared nonce", got)
	}
	if got := crossKeyMemberRows(t, pubK); len(got) != 0 {
		t.Fatalf("owner K indexed @ingest = %v, want empty (owner row is lazy @drain)", got)
	}
	if got := crossKeyMemberRows(t, pubL); len(got) != 0 {
		t.Fatalf("intra-key L indexed @ingest = %v, want empty (intra-key groups are never indexed)", got)
	}

	if _, _, err := reuse.DrainPending(ctx, s, testSolver(), pgstore.NewReuseSolveMemo()); err != nil {
		t.Fatalf("DrainPending: %v", err)
	}

	if got := crossKeyMemberRows(t, pubK); !got[ckmKey(kN.Sig.R)] {
		t.Fatalf("owner K not indexed @drain: cross_key_member(K)=%v, want the shared nonce", got)
	}
	if got := crossKeyMemberRows(t, pubJ); !got[ckmKey(jN.Sig.R)] {
		t.Fatalf("newcomer J not indexed @drain: cross_key_member(J)=%v", got)
	}
	if got := crossKeyMemberRows(t, pubL); len(got) != 0 {
		t.Fatalf("intra-key L indexed @drain = %v, want empty", got)
	}
}

func TestCrossKeyMemberIndexesHistoricalNonOwnerAtDrain(t *testing.T) {
	resetSigsAndKeys(t)
	s := newBareStore()
	ctx := context.Background()

	const dK, dJ, kShared = 0x3A, 0x3B, 0x6363
	kSig := testsig.ECDSANonceKey(t, dK, kShared, 501)
	jSig := testsig.ECDSANonceKey(t, dJ, kShared, 503)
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

	mustExec(t, `DELETE FROM bn.cross_key_member WHERE curve=$1 AND r=$2`, int16(secp), jSig.Sig.R)
	if got := crossKeyMemberRows(t, pubJ); len(got) != 0 {
		t.Fatalf("precondition: cross_key_member(J) = %v, want empty (historical newcomer)", got)
	}

	if _, _, err := reuse.DrainPending(ctx, s, testSolver(), pgstore.NewReuseSolveMemo()); err != nil {
		t.Fatalf("DrainPending: %v", err)
	}

	if got := crossKeyMemberRows(t, pubJ); !got[ckmKey(jSig.Sig.R)] {
		t.Fatalf("historical non-owner J not re-indexed @drain: cross_key_member(J)=%v — owner-only-@drain would lose it", got)
	}
	if got := crossKeyMemberRows(t, pubK); !got[ckmKey(kSig.Sig.R)] {
		t.Fatalf("owner K not indexed @drain: cross_key_member(K)=%v", got)
	}
}

func TestEnqueueKeyReuseGroupsSkipsIntraKeyGroups(t *testing.T) {
	resetSigsAndKeys(t)
	s := newBareStore()
	ctx := context.Background()

	pubK := bytes.Repeat([]byte{0xAB}, 33)
	pubJ := bytes.Repeat([]byte{0xCD}, 33)
	nCross := []byte{0xC1, 0x05}
	nIntra := []byte{0x1A, 0x7A}

	mustExec(t, `INSERT INTO bn.nonce_reuse_members (curve, r, pubkey, source, msg_hash, recovered)
		VALUES ($1,$2,$3,'test',$4,false)`, int16(secp), nIntra, pubK, []byte{0x01})
	mustExec(t, `INSERT INTO bn.nonce_reuse_members (curve, r, pubkey, source, msg_hash, recovered)
		VALUES ($1,$2,$3,'test',$4,false)`, int16(secp), nIntra, pubK, []byte{0x02})
	mustExec(t, `INSERT INTO bn.nonce_reuse_members (curve, r, pubkey, source, msg_hash, recovered)
		VALUES ($1,$2,$3,'test',$4,false)`, int16(secp), nCross, pubK, []byte{0x03})
	mustExec(t, `INSERT INTO bn.nonce_reuse_members (curve, r, pubkey, source, msg_hash, recovered)
		VALUES ($1,$2,$3,'test',$4,false)`, int16(secp), nCross, pubJ, []byte{0x04})
	mustExec(t, `INSERT INTO bn.cross_key_member (pubkey, curve, r) VALUES ($1,$2,$3)`, pubK, int16(secp), nCross)
	mustExec(t, `INSERT INTO bn.cross_key_member (pubkey, curve, r) VALUES ($1,$2,$3)`, pubJ, int16(secp), nCross)

	if err := s.EnqueueKeyReuseGroupsForTest(ctx, pubK); err != nil {
		t.Fatalf("EnqueueKeyReuseGroupsForTest: %v", err)
	}

	got := pendingReuseRows(t)
	if len(got) != 1 || !bytes.Equal(got[0], nCross) {
		t.Fatalf("pending_reuse after break-time re-enqueue = %x, want exactly the cross-key nonce %x (the intra-key nonce %x must NOT be re-enqueued)", got, nCross, nIntra)
	}
}

func TestKnownKeyWalkPrunesIntraKeyStar(t *testing.T) {
	resetSigsAndKeys(t)
	s := newBareStore()
	ctx := context.Background()

	const dK, dJ = 0x2C, 0x2D
	const nStar1, nStar2, nX = 0x81, 0x82, 0x83
	kStar1a := testsig.ECDSANonceKey(t, dK, nStar1, 301)
	kStar1b := testsig.ECDSANonceKey(t, dK, nStar1, 303)
	kStar2a := testsig.ECDSANonceKey(t, dK, nStar2, 305)
	kStar2b := testsig.ECDSANonceKey(t, dK, nStar2, 307)
	kX := testsig.ECDSANonceKey(t, dK, nX, 309)
	jX := testsig.ECDSANonceKey(t, dJ, nX, 311)
	if !bytes.Equal(kX.Sig.R, jX.Sig.R) {
		t.Fatal("setup: K and J must share nX ⇒ same r")
	}
	pubK, pubJ := kX.Pubkey, jX.Pubkey
	keyK, err := s.GetOrCreateKeyID(ctx, pubK, secp, v1.Algo_ALGO_ECDSA)
	if err != nil {
		t.Fatalf("GetOrCreateKeyID K: %v", err)
	}
	keyJ, err := s.GetOrCreateKeyID(ctx, pubJ, secp, v1.Algo_ALGO_ECDSA)
	if err != nil {
		t.Fatalf("GetOrCreateKeyID J: %v", err)
	}

	ingestECDSA(t, s, pubK, keyK, kX.Sig, 1)
	ingestECDSA(t, s, pubK, keyK, kStar1a.Sig, 2)
	ingestECDSA(t, s, pubK, keyK, kStar1b.Sig, 3)
	ingestECDSA(t, s, pubK, keyK, kStar2a.Sig, 4)
	ingestECDSA(t, s, pubK, keyK, kStar2b.Sig, 5)

	if _, tr, err := reuse.DrainPending(ctx, s, testSolver(), pgstore.NewReuseSolveMemo()); err != nil {
		t.Fatalf("DrainPending star: %v", err)
	} else if tr[pgstore.CauseDupNonce] != 1 {
		t.Fatalf("star drain transitions = %v, want K broken once via dup nonce", tr)
	}
	if st, _ := keyStatusPriv(t, pubK); st != 2 {
		t.Fatalf("K status after star drain = %d, want 2 (BROKEN)", st)
	}

	ingestECDSA(t, s, pubJ, keyJ, jX.Sig, 6)

	maxGroups, invocations := 0, 0
	if _, tr, err := reuse.DrainPending(ctx, s, groupSpySolver(&maxGroups, &invocations), pgstore.NewReuseSolveMemo()); err != nil {
		t.Fatalf("DrainPending nX: %v", err)
	} else if tr[pgstore.CauseSharedNonce] != 1 {
		t.Fatalf("nX drain transitions = %v, want J levered off K (one shared-nonce recovery)", tr)
	}
	if maxGroups != 1 {
		t.Fatalf("max (curve,r) groups per solve = %d, want 1 (C2 must prune the broken key's intra-key star)", maxGroups)
	}
	if st, priv := keyStatusPriv(t, pubJ); st != 2 || !bytes.Equal(priv, jX.Priv) {
		t.Fatalf("J after drain = (status %d, priv %x), want (2 BROKEN, %x) — levered off K", st, priv, jX.Priv)
	}
}
