package recover

import (
	"math/big"
	"testing"

	"bn/internal/curve"
	"bn/internal/eddsa"
)

func TestNonceFromKeyECDSARoundTrips(t *testing.T) {
	c := curve.Secp256k1
	d := testScalar(c, 1301)
	k := testScalar(c, 1302)
	m := testScalar(c, 1303)
	r, s := sign(c, d, k, m)

	got, ok := NonceFromKey(c, d, Sig{R: r, S: s, MsgHash: m})
	if !ok {
		t.Fatal("NonceFromKey: ok=false for a genuine signature")
	}
	if got.Cmp(k) != 0 {
		t.Fatalf("NonceFromKey = %x, want planted nonce %x", got, k)
	}
}

func TestCrossKeyECDSARecoversOtherKey(t *testing.T) {
	c := curve.Secp256k1
	d1 := testScalar(c, 1311)
	d2 := testScalar(c, 1312)
	k := testScalar(c, 1313)
	m1 := testScalar(c, 1314)
	m2 := testScalar(c, 1315)
	r1, s1 := sign(c, d1, k, m1)
	r2, s2 := sign(c, d2, k, m2)
	if r1.Cmp(r2) != 0 {
		t.Fatal("a shared nonce must produce the same r across keys")
	}

	kk, ok := NonceFromKey(c, d1, Sig{R: r1, S: s1, MsgHash: m1})
	if !ok {
		t.Fatal("NonceFromKey failed")
	}
	assertRecovers(t, c, kk, Sig{R: r2, S: s2, MsgHash: m2}, d2)

	kk2, ok := NonceFromKey(c, d2, Sig{R: r2, S: s2, MsgHash: m2})
	if !ok {
		t.Fatal("reverse NonceFromKey failed")
	}
	assertRecovers(t, c, kk2, Sig{R: r1, S: s1, MsgHash: m1}, d1)
}

func TestCrossKeyECDSAAbsorbsLowSFlip(t *testing.T) {
	c := curve.Secp256k1
	d1 := testScalar(c, 1321)
	d2 := testScalar(c, 1322)
	k := testScalar(c, 1323)
	m1 := testScalar(c, 1324)
	m2 := testScalar(c, 1325)
	r1, s1 := sign(c, d1, k, m1)
	r2, s2 := sign(c, d2, k, m2)
	s2flip := new(big.Int).Sub(c.Order(), s2)

	kk, _ := NonceFromKey(c, d1, Sig{R: r1, S: s1, MsgHash: m1})
	assertRecovers(t, c, kk, Sig{R: r2, S: s2flip, MsgHash: m2}, d2)
}

func TestCrossKeyECDSARejectsWrongNonce(t *testing.T) {
	c := curve.Secp256k1
	d2 := testScalar(c, 1332)
	k := testScalar(c, 1333)
	m2 := testScalar(c, 1335)
	r2, s2 := sign(c, d2, k, m2)
	wrong := testScalar(c, 1339)

	if _, ok, err := KeyFromKnownNonce(c, wrong, Sig{R: r2, S: s2, MsgHash: m2}, pubkey(c, d2)); ok || err != nil {
		t.Fatalf("expected no recovery for a wrong nonce, got ok=%v err=%v", ok, err)
	}
}

func TestCrossKeyECDSAAllCurves(t *testing.T) {
	for _, c := range curve.All {
		d1 := testScalar(c, 1341)
		d2 := testScalar(c, 1342)
		k := testScalar(c, 1343)
		m1 := testScalar(c, 1344)
		m2 := testScalar(c, 1345)
		r1, s1 := sign(c, d1, k, m1)
		r2, s2 := sign(c, d2, k, m2)
		kk, ok := NonceFromKey(c, d1, Sig{R: r1, S: s1, MsgHash: m1})
		if !ok {
			t.Fatalf("curve %d: NonceFromKey failed", c)
		}
		assertRecovers(t, c, kk, Sig{R: r2, S: s2, MsgHash: m2}, d2)
	}
}

func TestCrossKeySchnorrRecoversOtherKey(t *testing.T) {
	for _, c := range curve.All {
		d1 := testScalar(c, 1351)
		d2 := testScalar(c, 1352)
		k := testScalar(c, 1353)
		m1 := testScalar(c, 1354)
		m2 := testScalar(c, 1355)
		r1, s1 := signSchnorr(c, d1, k, m1)
		r2, s2 := signSchnorr(c, d2, k, m2)
		if r1.Cmp(r2) != 0 {
			t.Fatalf("curve %d: a shared nonce must share r (even-Y BIP340)", c)
		}
		dCanon1, _ := c.EvenYCanonical(d1)
		kk, ok := NonceFromKeySchnorr(c, dCanon1, pubkeySchnorr(c, d1), Sig{R: r1, S: s1, MsgHash: m1})
		if !ok {
			t.Fatalf("curve %d: NonceFromKeySchnorr failed", c)
		}
		got, ok, err := KeyFromKnownNonceSchnorr(c, kk, pubkeySchnorr(c, d2),
			Sig{R: r2, S: s2, MsgHash: m2}, true)
		if err != nil || !ok {
			t.Fatalf("curve %d: KeyFromKnownNonceSchnorr ok=%v err=%v", c, ok, err)
		}
		dCanon2, _ := c.EvenYCanonical(d2)
		want := make([]byte, c.FieldBytes())
		dCanon2.FillBytes(want)
		if !bytesEqual(got, want) {
			t.Fatalf("curve %d: recovered %x, want d_canon2 %x", c, got, want)
		}
	}
}

func TestCrossKeySchnorrRawRecoversNMinusKPartner(t *testing.T) {
	c := curve.Secp256k1
	n := c.Order()
	dA := testScalar(c, 1371)
	dB := testScalar(c, 1372)
	k := testScalar(c, 1373)
	mA := testScalar(c, 1374)
	mB := testScalar(c, 1375)

	dCanonA, _ := c.EvenYCanonical(dA)
	negK := new(big.Int).Sub(n, k)
	rA, sA := signSchnorrRaw(c, dCanonA, k, mA)
	rB, sB := signSchnorrRaw(c, dB, negK, mB)
	if rA.Cmp(rB) != 0 {
		t.Fatal("a ±k nonce pair must share r (R and −R share an x-coordinate)")
	}

	kk, ok := NonceFromKeySchnorr(c, dCanonA, pubkeySchnorr(c, dA), Sig{R: rA, S: sA, MsgHash: mA})
	if !ok {
		t.Fatal("NonceFromKeySchnorr failed")
	}
	if _, ok, _ := KeyFromKnownNonceSchnorr(c, kk, pubkeySchnorr(c, dB),
		Sig{R: rB, S: sB, MsgHash: mB}, true); ok {
		t.Fatal("normalized recovery must miss the n−k partner (no spurious match)")
	}
	got, ok, err := KeyFromKnownNonceSchnorr(c, kk, pubkeySchnorr(c, dB),
		Sig{R: rB, S: sB, MsgHash: mB}, false)
	if err != nil || !ok {
		t.Fatalf("raw recovery: ok=%v err=%v", ok, err)
	}
	dCanonB, _ := c.EvenYCanonical(dB)
	want := make([]byte, c.FieldBytes())
	dCanonB.FillBytes(want)
	if !bytesEqual(got, want) {
		t.Fatalf("recovered %x, want d_canon(B) %x", got, want)
	}
}

func TestCrossKeyEdDSARecoversOtherKey(t *testing.T) {
	for _, c := range eddsa.All {
		a1 := eddsaScalar(c, 1361)
		a2 := eddsaScalar(c, 1362)
		k := eddsaScalar(c, 1363)
		e1 := eddsaScalar(c, 1364)
		e2 := eddsaScalar(c, 1365)
		r1, s1 := signEdDSA(c, a1, k, e1)
		r2, s2 := signEdDSA(c, a2, k, e2)
		if r1.Cmp(r2) != 0 {
			t.Fatalf("curve %d: a shared nonce must share R_enc", c)
		}
		kk, ok := NonceFromKeyEdDSA(c, a1, Sig{R: r1, S: s1, MsgHash: e1})
		if !ok {
			t.Fatalf("curve %d: NonceFromKeyEdDSA failed", c)
		}
		got, ok, err := KeyFromKnownNonceEdDSA(c, kk, Sig{R: r2, S: s2, MsgHash: e2},
			c.ScalarMulBaseEncoded(a2))
		if err != nil || !ok {
			t.Fatalf("curve %d: KeyFromKnownNonceEdDSA ok=%v err=%v", c, ok, err)
		}
		want := make([]byte, c.EncodingLen())
		a2.FillBytes(want)
		if !bytesEqual(got, want) {
			t.Fatalf("curve %d: recovered %x, want a2 %x", c, got, want)
		}
	}
}

func assertRecovers(t *testing.T, c curve.Curve, k *big.Int, sig Sig, want *big.Int) {
	t.Helper()
	got, ok, err := KeyFromKnownNonce(c, k, sig, pubkey(c, want))
	if err != nil || !ok {
		t.Fatalf("KeyFromKnownNonce: ok=%v err=%v", ok, err)
	}
	w := make([]byte, c.FieldBytes())
	want.FillBytes(w)
	if !bytesEqual(got, w) {
		t.Fatalf("recovered %x, want %x", got, w)
	}
}
