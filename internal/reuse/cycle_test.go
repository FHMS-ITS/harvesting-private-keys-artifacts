package reuse_test

import (
	"bytes"
	"io"
	"log/slog"
	"math/big"
	"testing"

	"bn/internal/curve"
	"bn/internal/pgstore"
	"bn/internal/reuse"
	"bn/internal/testsig"
	v1 "bn/schemas/gen/go/biased_nonces/v1"
)

func quietLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}

func memberSchnorr(keyID int64, k testsig.Keyed) pgstore.ReuseMember {
	return pgstore.ReuseMember{
		Curve: int16(v1.Curve_CURVE_SECP256K1), Algo: int16(v1.Algo_ALGO_SCHNORR), Normalized: true,
		R: k.Sig.R, S: k.Sig.S, MsgHash: k.Sig.MsgHash, KeyID: keyID, Pubkey: k.Pubkey, Source: "schnorr",
	}
}

func memberSchnorrRaw(keyID int64, k testsig.Keyed, known bool) pgstore.ReuseMember {
	m := pgstore.ReuseMember{
		Curve: int16(v1.Curve_CURVE_SECP256K1), Algo: int16(v1.Algo_ALGO_SCHNORR), Normalized: false,
		R: k.Sig.R, S: k.Sig.S, MsgHash: k.Sig.MsgHash, KeyID: keyID, Pubkey: k.Pubkey, Source: "raw-schnorr",
	}
	if known {
		m.KnownPriv = k.Priv
	}
	return m
}

func memberEdDSA(keyID int64, k testsig.Keyed) pgstore.ReuseMember {
	return pgstore.ReuseMember{
		Curve: int16(v1.Curve_CURVE_EDWARDS25519), Algo: int16(v1.Algo_ALGO_EDDSA),
		R: k.Sig.R, S: k.Sig.S, MsgHash: k.Sig.MsgHash, KeyID: keyID, Pubkey: k.Pubkey, Source: "eddsa",
	}
}

func memberFakeR(keyID int64, k testsig.Keyed, fakeR []byte) pgstore.ReuseMember {
	m := member(keyID, k, false)
	m.R = fakeR
	return m
}

func TestCycleRecoversPlanted4Cycle(t *testing.T) {
	a1 := testsig.ECDSANonceKey(t, 0xAAAA, 11, 1001)
	a2 := testsig.ECDSANonceKey(t, 0xAAAA, 22, 1002)
	b1 := testsig.ECDSANonceKey(t, 0xBBBB, 11, 1003)
	b2 := testsig.ECDSANonceKey(t, 0xBBBB, 22, 1004)

	members := []pgstore.ReuseMember{
		member(1, a1, false), member(1, a2, false),
		member(2, b1, false), member(2, b2, false),
	}
	_, recs, stats, err := reuse.CycleDetect(members, 4096, reuse.InlineSeedBudget, quietLogger())
	if err != nil {
		t.Fatalf("CycleDetect: %v", err)
	}
	if stats.Cyclic != 1 {
		t.Fatalf("cyclic components = %d, want 1", stats.Cyclic)
	}
	if len(recs) != 2 {
		t.Fatalf("recoveries = %d, want 2", len(recs))
	}
	ra, ok := recoveryFor(recs, a1.Pubkey)
	if !ok || !bytes.Equal(ra.Privkey, a1.Priv) {
		t.Fatalf("key A not recovered to planted priv (ok=%v)", ok)
	}
	rb, ok := recoveryFor(recs, b1.Pubkey)
	if !ok || !bytes.Equal(rb.Privkey, b1.Priv) {
		t.Fatalf("key B not recovered to planted priv (ok=%v)", ok)
	}
}

func TestCycleTreeIsUnderdetermined(t *testing.T) {
	a := testsig.ECDSANonceKey(t, 0xAAAA, 11, 1001)
	b := testsig.ECDSANonceKey(t, 0xBBBB, 11, 1002)

	_, recs, stats, err := reuse.CycleDetect([]pgstore.ReuseMember{
		member(1, a, false),
		member(2, b, false),
	}, 4096, reuse.InlineSeedBudget, quietLogger())
	if err != nil {
		t.Fatalf("CycleDetect: %v", err)
	}
	if stats.Cyclic != 0 {
		t.Fatalf("cyclic components = %d, want 0 (tree)", stats.Cyclic)
	}
	if len(recs) != 0 {
		t.Fatalf("recoveries = %d, want 0 (underdetermined)", len(recs))
	}
}

func TestCycleRecoversCompleteBipartite(t *testing.T) {
	keys := []int64{0xA, 0xB}
	nonces := []int64{31, 32, 33}
	var members []pgstore.ReuseMember
	h := int64(2000)
	for ki, d := range keys {
		for _, k := range nonces {
			h++
			members = append(members, member(int64(ki+1), testsig.ECDSANonceKey(t, d, k, h), false))
		}
	}
	_, recs, stats, err := reuse.CycleDetect(members, 4096, reuse.InlineSeedBudget, quietLogger())
	if err != nil {
		t.Fatalf("CycleDetect: %v", err)
	}
	if stats.Cyclic != 1 || len(recs) != 2 {
		t.Fatalf("cyclic=%d recoveries=%d, want 1/2", stats.Cyclic, len(recs))
	}
}

func TestCycleComponentDecomposition(t *testing.T) {
	mk := func(d, k, h int64, key int64, out *[]pgstore.ReuseMember) {
		*out = append(*out, member(key, testsig.ECDSANonceKey(t, d, k, h), false))
	}
	var members []pgstore.ReuseMember
	mk(0xA1, 41, 3001, 1, &members)
	mk(0xA1, 42, 3002, 1, &members)
	mk(0xB1, 41, 3003, 2, &members)
	mk(0xB1, 42, 3004, 2, &members)
	mk(0xC1, 43, 3005, 3, &members)
	mk(0xC1, 44, 3006, 3, &members)
	mk(0xD1, 43, 3007, 4, &members)
	mk(0xD1, 44, 3008, 4, &members)

	_, recs, stats, err := reuse.CycleDetect(members, 4096, reuse.InlineSeedBudget, quietLogger())
	if err != nil {
		t.Fatalf("CycleDetect: %v", err)
	}
	if stats.Components != 2 || stats.Cyclic != 2 || len(recs) != 4 {
		t.Fatalf("components=%d cyclic=%d recoveries=%d, want 2/2/4", stats.Components, stats.Cyclic, len(recs))
	}
}

func TestCycleSizeGuardSkipsAndLogs(t *testing.T) {
	a1 := testsig.ECDSANonceKey(t, 0xAAAA, 11, 1001)
	a2 := testsig.ECDSANonceKey(t, 0xAAAA, 22, 1002)
	b1 := testsig.ECDSANonceKey(t, 0xBBBB, 11, 1003)
	b2 := testsig.ECDSANonceKey(t, 0xBBBB, 22, 1004)
	members := []pgstore.ReuseMember{
		member(1, a1, false), member(1, a2, false),
		member(2, b1, false), member(2, b2, false),
	}
	var buf bytes.Buffer
	log := slog.New(slog.NewTextHandler(&buf, nil))

	_, recs, stats, err := reuse.CycleDetect(members, 2, reuse.InlineSeedBudget, log)
	if err != nil {
		t.Fatalf("CycleDetect: %v", err)
	}
	if stats.SkippedTooLarge != 1 || stats.Cyclic != 0 || len(recs) != 0 {
		t.Fatalf("skipped=%d cyclic=%d recs=%d, want 1/0/0", stats.SkippedTooLarge, stats.Cyclic, len(recs))
	}
	if !bytes.Contains(buf.Bytes(), []byte("oversized")) {
		t.Fatalf("expected a loud 'oversized' log line, got: %s", buf.String())
	}
}

func TestCycleRecoversSchnorr4Cycle(t *testing.T) {
	a1 := testsig.SchnorrNonceKey(t, 0xA1, 11, 1001)
	a2 := testsig.SchnorrNonceKey(t, 0xA1, 22, 1002)
	b1 := testsig.SchnorrNonceKey(t, 0xB2, 11, 1003)
	b2 := testsig.SchnorrNonceKey(t, 0xB2, 22, 1004)
	members := []pgstore.ReuseMember{
		memberSchnorr(1, a1), memberSchnorr(1, a2),
		memberSchnorr(2, b1), memberSchnorr(2, b2),
	}
	_, recs, stats, err := reuse.CycleDetect(members, 4096, reuse.InlineSeedBudget, quietLogger())
	if err != nil {
		t.Fatalf("CycleDetect: %v", err)
	}
	if stats.Cyclic != 1 || len(recs) != 2 {
		t.Fatalf("cyclic=%d recoveries=%d, want 1/2", stats.Cyclic, len(recs))
	}
	if ra, ok := recoveryFor(recs, a1.Pubkey); !ok || !bytes.Equal(ra.Privkey, a1.Priv) {
		t.Fatalf("Schnorr key A not recovered to canonical priv (ok=%v)", ok)
	}
}

func TestCycleRecoversRawSchnorr4Cycle(t *testing.T) {
	a1 := testsig.SchnorrRawNonceKey(t, 0xA1, 11, 1001, true)
	a2 := testsig.SchnorrRawNonceKey(t, 0xA1, 22, 1002, true)
	b1 := testsig.SchnorrRawNonceKey(t, 0xB2, 11, 1003, false)
	b2 := testsig.SchnorrRawNonceKey(t, 0xB2, 22, 1004, false)
	members := []pgstore.ReuseMember{
		memberSchnorrRaw(1, a1, false), memberSchnorrRaw(1, a2, false),
		memberSchnorrRaw(2, b1, false), memberSchnorrRaw(2, b2, false),
	}
	_, recs, stats, err := reuse.CycleDetect(members, 4096, reuse.InlineSeedBudget, quietLogger())
	if err != nil {
		t.Fatalf("CycleDetect: %v", err)
	}
	if stats.Cyclic != 1 || len(recs) != 2 {
		t.Fatalf("cyclic=%d recoveries=%d, want 1/2", stats.Cyclic, len(recs))
	}
	if ra, ok := recoveryFor(recs, a1.Pubkey); !ok || !bytes.Equal(ra.Privkey, a1.Priv) {
		t.Fatalf("raw Schnorr key A (odd-Y) not recovered to canonical priv (ok=%v)", ok)
	}
	if rb, ok := recoveryFor(recs, b1.Pubkey); !ok || !bytes.Equal(rb.Privkey, b1.Priv) {
		t.Fatalf("raw Schnorr key B (even-Y) not recovered to canonical priv (ok=%v)", ok)
	}
}

func TestCycleRecoversEdDSA4Cycle(t *testing.T) {
	a1 := testsig.EdDSANonceKey(t, 0xA1, 11, 1001)
	a2 := testsig.EdDSANonceKey(t, 0xA1, 22, 1002)
	b1 := testsig.EdDSANonceKey(t, 0xB2, 11, 1003)
	b2 := testsig.EdDSANonceKey(t, 0xB2, 22, 1004)
	members := []pgstore.ReuseMember{
		memberEdDSA(1, a1), memberEdDSA(1, a2),
		memberEdDSA(2, b1), memberEdDSA(2, b2),
	}
	_, recs, stats, err := reuse.CycleDetect(members, 4096, reuse.InlineSeedBudget, quietLogger())
	if err != nil {
		t.Fatalf("CycleDetect: %v", err)
	}
	if stats.Cyclic != 1 || len(recs) != 2 {
		t.Fatalf("cyclic=%d recoveries=%d, want 1/2", stats.Cyclic, len(recs))
	}
	if ra, ok := recoveryFor(recs, a1.Pubkey); !ok || !bytes.Equal(ra.Privkey, a1.Priv) {
		t.Fatalf("EdDSA scalar A not recovered (ok=%v)", ok)
	}
}

func TestCycleSignRecoversInconsistentAlongsideClean(t *testing.T) {
	n := curve.Secp256k1.Order()
	negK := new(big.Int).Sub(n, big.NewInt(11))

	a1 := testsig.ECDSANonceKey(t, 0xA, 11, 1001)
	a2 := testsig.ECDSANonceKey(t, 0xA, 22, 1002)
	b1 := testsig.ECDSANonceKey(t, 0xB, 11, 1003)
	b2 := testsig.ECDSANonceKey(t, 0xB, 22, 1004)
	c1 := testsig.ECDSANonceKey(t, 0xC, 11, 1005)
	c2 := testsig.ECDSANonceKeyBig(t, 0xC, negK, 1006)
	d1 := testsig.ECDSANonceKey(t, 0xD, 33, 2001)
	d2 := testsig.ECDSANonceKey(t, 0xD, 44, 2002)
	e1 := testsig.ECDSANonceKey(t, 0xE, 33, 2003)
	e2 := testsig.ECDSANonceKey(t, 0xE, 44, 2004)

	members := []pgstore.ReuseMember{
		member(1, a1, false), member(1, a2, false),
		member(2, b1, false), member(2, b2, false),
		member(3, c1, false), member(3, c2, false),
		member(4, d1, false), member(4, d2, false),
		member(5, e1, false), member(5, e2, false),
	}
	var buf bytes.Buffer
	_, recs, stats, err := reuse.CycleDetect(members, 4096, reuse.InlineSeedBudget, slog.New(slog.NewTextHandler(&buf, nil)))
	if err != nil {
		t.Fatalf("CycleDetect: %v", err)
	}
	if stats.SignRecovered != 1 || stats.Cyclic != 1 || stats.SkippedInconsistent != 0 {
		t.Fatalf("signRecovered=%d cyclic=%d skippedInconsistent=%d, want 1/1/0",
			stats.SignRecovered, stats.Cyclic, stats.SkippedInconsistent)
	}
	if len(recs) != 5 {
		t.Fatalf("recoveries = %d, want 5 (A,B,C,D,E)", len(recs))
	}
	for _, k := range []testsig.Keyed{a1, b1, c1, d1, e1} {
		if r, ok := recoveryFor(recs, k.Pubkey); !ok || !bytes.Equal(r.Privkey, k.Priv) {
			t.Fatalf("key %x not recovered to planted priv (ok=%v)", k.Pubkey, ok)
		}
	}
	if bytes.Contains(buf.Bytes(), []byte("inconsistent")) {
		t.Fatalf("recovered component must NOT log a skip line, got: %s", buf.String())
	}
}

func TestCycleCrossAlgoSameRSplit(t *testing.T) {
	a1 := testsig.ECDSANonceKey(t, 0xAAAA, 11, 1001)
	a2 := testsig.ECDSANonceKey(t, 0xAAAA, 22, 1002)
	b1 := testsig.ECDSANonceKey(t, 0xBBBB, 11, 1003)
	b2 := testsig.ECDSANonceKey(t, 0xBBBB, 22, 1004)
	sc := testsig.SchnorrNonceKey(t, 0xCCCC, 11, 1005)
	if !bytes.Equal(sc.Sig.R, a1.Sig.R) {
		t.Skipf("R.x >= n for this nonce, no cross-algo r-collision to exercise")
	}
	members := []pgstore.ReuseMember{
		member(1, a1, false), member(1, a2, false),
		member(2, b1, false), member(2, b2, false),
		memberSchnorr(3, sc),
	}
	_, recs, stats, err := reuse.CycleDetect(members, 4096, reuse.InlineSeedBudget, quietLogger())
	if err != nil {
		t.Fatalf("CycleDetect: %v", err)
	}
	if stats.Components != 2 {
		t.Fatalf("components = %d, want 2 (ECDSA cycle + Schnorr singleton)", stats.Components)
	}
	if len(recs) != 2 {
		t.Fatalf("recoveries = %d, want 2 (ECDSA only)", len(recs))
	}
	if _, ok := recoveryFor(recs, sc.Pubkey); ok {
		t.Fatal("Schnorr singleton must not be recovered")
	}
}

func TestCycleBootstrapsSignConflatedComponent(t *testing.T) {
	n := curve.Secp256k1.Order()
	negK := new(big.Int).Sub(n, big.NewInt(11))

	a1 := testsig.ECDSANonceKey(t, 0xAAAA, 11, 1001)
	a2 := testsig.ECDSANonceKey(t, 0xAAAA, 22, 1002)
	b1 := testsig.ECDSANonceKey(t, 0xBBBB, 11, 1003)
	b2 := testsig.ECDSANonceKey(t, 0xBBBB, 22, 1004)
	c1 := testsig.ECDSANonceKeyBig(t, 0xCCCC, negK, 1005)
	c2 := testsig.ECDSANonceKey(t, 0xCCCC, 22, 1006)

	members := []pgstore.ReuseMember{
		member(1, a1, false), member(1, a2, false),
		member(2, b1, false), member(2, b2, false),
		member(3, c1, false), member(3, c2, false),
	}
	_, recs, stats, err := reuse.CycleDetect(members, 4096, reuse.InlineSeedBudget, quietLogger())
	if err != nil {
		t.Fatalf("CycleDetect: %v", err)
	}
	if stats.SignRecovered != 1 || stats.SkippedInconsistent != 0 || stats.Cyclic != 0 {
		t.Fatalf("signRecovered=%d skippedInconsistent=%d cyclic=%d, want 1/0/0",
			stats.SignRecovered, stats.SkippedInconsistent, stats.Cyclic)
	}
	if len(recs) != 3 {
		t.Fatalf("recoveries = %d, want 3", len(recs))
	}
	for _, k := range []testsig.Keyed{a1, b1, c1} {
		if r, ok := recoveryFor(recs, k.Pubkey); !ok || !bytes.Equal(r.Privkey, k.Priv) {
			t.Fatalf("key %x not recovered to planted priv (ok=%v)", k.Pubkey, ok)
		}
	}
}

func TestCycleRecoversConsistentButWrong4Cycle(t *testing.T) {
	n := curve.Secp256k1.Order()
	negK := new(big.Int).Sub(n, big.NewInt(11))

	a1 := testsig.ECDSANonceKey(t, 0xAAAA, 11, 1001)
	a2 := testsig.ECDSANonceKey(t, 0xAAAA, 22, 1002)
	b1 := testsig.ECDSANonceKeyBig(t, 0xBBBB, negK, 1003)
	b2 := testsig.ECDSANonceKey(t, 0xBBBB, 22, 1004)

	members := []pgstore.ReuseMember{
		member(1, a1, false), member(1, a2, false),
		member(2, b1, false), member(2, b2, false),
	}
	_, recs, stats, err := reuse.CycleDetect(members, 4096, reuse.InlineSeedBudget, quietLogger())
	if err != nil {
		t.Fatalf("CycleDetect: %v", err)
	}
	if stats.SignRecovered != 1 || stats.Cyclic != 0 || stats.SkippedInconsistent != 0 {
		t.Fatalf("signRecovered=%d cyclic=%d skipped=%d, want 1/0/0",
			stats.SignRecovered, stats.Cyclic, stats.SkippedInconsistent)
	}
	if len(recs) != 2 {
		t.Fatalf("recoveries = %d, want 2", len(recs))
	}
	for _, k := range []testsig.Keyed{a1, b1} {
		if r, ok := recoveryFor(recs, k.Pubkey); !ok || !bytes.Equal(r.Privkey, k.Priv) {
			t.Fatalf("key %x not recovered to planted priv (ok=%v)", k.Pubkey, ok)
		}
	}
}

func TestCycleSkipsGenuinelyUnrecoverable(t *testing.T) {
	a11 := testsig.ECDSANonceKey(t, 0xA, 11, 3001)
	a22 := testsig.ECDSANonceKey(t, 0xA, 22, 3002)
	a77 := testsig.ECDSANonceKey(t, 0xA, 77, 3003)
	b88 := testsig.ECDSANonceKey(t, 0xB, 88, 3004)
	b99 := testsig.ECDSANonceKey(t, 0xB, 99, 3005)

	r1, r2 := a11.Sig.R, a22.Sig.R
	members := []pgstore.ReuseMember{
		member(1, a11, false),
		member(1, a22, false),
		memberFakeR(1, a77, r1),
		memberFakeR(2, b88, r1),
		memberFakeR(2, b99, r2),
	}
	var buf bytes.Buffer
	_, recs, stats, err := reuse.CycleDetect(members, 4096, reuse.InlineSeedBudget, slog.New(slog.NewTextHandler(&buf, nil)))
	if err != nil {
		t.Fatalf("CycleDetect must not abort on a genuinely-unrecoverable component: %v", err)
	}
	if stats.SkippedInconsistent != 1 || stats.SignRecovered != 0 {
		t.Fatalf("skippedInconsistent=%d signRecovered=%d, want 1/0", stats.SkippedInconsistent, stats.SignRecovered)
	}
	if len(recs) != 0 {
		t.Fatalf("recoveries = %d, want 0 (no false key from coincidental collisions)", len(recs))
	}
	if !bytes.Contains(buf.Bytes(), []byte("inconsistent")) {
		t.Fatalf("expected a loud 'inconsistent' skip log, got: %s", buf.String())
	}
}

func TestCycleSignRecoverySkipsNoiseCycleThenRecovers(t *testing.T) {
	n := curve.Secp256k1.Order()
	negA := new(big.Int).Sub(n, big.NewInt(101))

	pN1 := testsig.ECDSANonceKey(t, 0xA1, 101, 2001)
	pN2 := testsig.ECDSANonceKey(t, 0xA1, 102, 2002)
	qN2 := testsig.ECDSANonceKey(t, 0xB1, 102, 2003)
	qN3 := testsig.ECDSANonceKey(t, 0xB1, 103, 2004)
	rN3 := testsig.ECDSANonceKey(t, 0xC1, 103, 2005)
	rN1 := testsig.ECDSANonceKeyBig(t, 0xC1, negA, 2006)

	n1 := pN1.Sig.R
	q := testsig.ECDSANonceKey(t, 0x9, 777, 9001).Sig.R
	members := []pgstore.ReuseMember{
		member(1, pN1, false), member(1, pN2, false),
		member(2, qN2, false), member(2, qN3, false),
		member(3, rN3, false), member(3, rN1, false),
		memberFakeR(4, testsig.ECDSANonceKey(t, 0xD1, 201, 3001), n1),
		memberFakeR(4, testsig.ECDSANonceKey(t, 0xD1, 202, 3002), q),
		memberFakeR(5, testsig.ECDSANonceKey(t, 0xE1, 203, 3003), n1),
		memberFakeR(5, testsig.ECDSANonceKey(t, 0xE1, 204, 3004), q),
	}
	_, recs, stats, err := reuse.CycleDetect(members, 4096, reuse.InlineSeedBudget, quietLogger())
	if err != nil {
		t.Fatalf("CycleDetect: %v", err)
	}
	if stats.SignRecovered != 1 {
		t.Fatalf("signRecovered = %d, want 1", stats.SignRecovered)
	}
	if len(recs) != 3 {
		t.Fatalf("recoveries = %d, want 3 (P,Q,R only)", len(recs))
	}
	for _, k := range []testsig.Keyed{pN1, qN2, rN3} {
		if r, ok := recoveryFor(recs, k.Pubkey); !ok || !bytes.Equal(r.Privkey, k.Priv) {
			t.Fatalf("ring key %x not recovered to planted priv (ok=%v)", k.Pubkey, ok)
		}
	}
}

func TestCycleCoincidentalBridgeReSeeds(t *testing.T) {
	a1 := testsig.ECDSANonceKey(t, 0xA1, 11, 4001)
	a2 := testsig.ECDSANonceKey(t, 0xA1, 22, 4002)
	b1 := testsig.ECDSANonceKey(t, 0xB1, 11, 4003)
	b2 := testsig.ECDSANonceKey(t, 0xB1, 22, 4004)
	c3 := testsig.ECDSANonceKey(t, 0xC1, 33, 4005)
	c4 := testsig.ECDSANonceKey(t, 0xC1, 44, 4006)
	d3 := testsig.ECDSANonceKey(t, 0xD1, 33, 4007)
	d4 := testsig.ECDSANonceKey(t, 0xD1, 44, 4008)
	bBridge := testsig.ECDSANonceKey(t, 0xB1, 55, 4009)
	rBridge := bBridge.Sig.R
	cFake := testsig.ECDSANonceKey(t, 0xC1, 66, 4010)

	members := []pgstore.ReuseMember{
		member(1, a1, false), member(1, a2, false),
		member(2, b1, false), member(2, b2, false),
		member(3, c3, false), member(3, c4, false),
		member(4, d3, false), member(4, d4, false),
		member(2, bBridge, false),
		memberFakeR(3, cFake, rBridge),
	}
	_, recs, stats, err := reuse.CycleDetect(members, 4096, reuse.InlineSeedBudget, quietLogger())
	if err != nil {
		t.Fatalf("CycleDetect: %v", err)
	}
	if stats.Stuck != 0 {
		t.Fatalf("stuck=%d, want 0 (both pieces are recoverable via the outer loop)", stats.Stuck)
	}
	for _, k := range []testsig.Keyed{a1, b1, c3, d3} {
		if r, ok := recoveryFor(recs, k.Pubkey); !ok || !bytes.Equal(r.Privkey, k.Priv) {
			t.Fatalf("bridged key %x not recovered (ok=%v) — the outer re-seed loop must recover both pieces", k.Pubkey, ok)
		}
	}
}

func TestCycleHubLeveredNotDensified(t *testing.T) {
	n := curve.Secp256k1.Order()
	negK11 := new(big.Int).Sub(n, big.NewInt(11))
	hub := []pgstore.ReuseMember{
		member(1, testsig.ECDSANonceKeyBig(t, 0xD0, negK11, 5001), false),
		member(1, testsig.ECDSANonceKey(t, 0xD0, 22, 5002), false),
		member(1, testsig.ECDSANonceKey(t, 0xD0, 33, 5003), false),
		member(1, testsig.ECDSANonceKey(t, 0xD0, 44, 5004), false),
		member(1, testsig.ECDSANonceKey(t, 0xD0, 55, 5005), false),
		member(1, testsig.ECDSANonceKey(t, 0xD0, 66, 5006), false),
		member(2, testsig.ECDSANonceKey(t, 0xD1, 11, 5007), false),
		member(2, testsig.ECDSANonceKey(t, 0xD1, 22, 5008), false),
		member(3, testsig.ECDSANonceKey(t, 0xD2, 33, 5009), false),
		member(3, testsig.ECDSANonceKey(t, 0xD2, 44, 5010), false),
		member(4, testsig.ECDSANonceKey(t, 0xD3, 55, 5011), false),
		member(4, testsig.ECDSANonceKey(t, 0xD3, 66, 5012), false),
	}
	_, recs, stats, err := reuse.CycleDetect(hub, 4096, reuse.InlineSeedBudget, quietLogger())
	if err != nil {
		t.Fatalf("CycleDetect: %v", err)
	}
	if stats.Stuck != 0 || len(recs) != 4 {
		t.Fatalf("stuck=%d recs=%d, want 0/4 (hub + 3 partners all recover via the lever)", stats.Stuck, len(recs))
	}
	for _, want := range []int64{0xD0, 0xD1, 0xD2, 0xD3} {
		found := false
		for _, r := range recs {
			if new(big.Int).SetBytes(r.Privkey).Int64() == want {
				found = true
			}
		}
		if !found {
			t.Fatalf("key d=%#x not recovered", want)
		}
	}
}
