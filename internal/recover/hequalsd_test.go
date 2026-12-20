package recover

import (
	"math/big"
	"testing"

	"bn/internal/curve"
	"bn/internal/eddsa"
)

func TestHEqualsDRejectsNormalECDSASignature(t *testing.T) {
	c := curve.Secp256k1
	d := testScalar(c, 1301)
	k := testScalar(c, 1302)
	m := testScalar(c, 1303)
	r, s := sign(c, d, k, m)
	if got, ok, err := RecoverHEqualsD(c, pubkey(c, d), Sig{R: r, S: s, MsgHash: m}); ok || err != nil {
		t.Fatalf("k=h recovered %x from a normal ECDSA signature (ok=%v err=%v)", got, ok, err)
	}
}

func TestHEqualsDRejectsNormalSchnorrSignature(t *testing.T) {
	c := curve.Secp256k1
	d := testScalar(c, 1311)
	k := testScalar(c, 1312)
	m := testScalar(c, 1313)
	r, s := signSchnorr(c, d, k, m)
	if got, ok, err := RecoverHEqualsDSchnorr(c, pubkeySchnorr(c, d), Sig{R: r, S: s, MsgHash: m}, true); ok || err != nil {
		t.Fatalf("k=h recovered %x from a normal Schnorr signature (ok=%v err=%v)", got, ok, err)
	}
}

func TestHEqualsDRejectsEdDSANonceNotCandidate(t *testing.T) {
	c := eddsa.Ed25519
	a := eddsaScalar(c, 1321)
	k := eddsaScalar(c, 1322)
	cand := eddsaScalar(c, 1323)
	e := eddsaScalar(c, 1324)
	rEnc, s := signEdDSA(c, a, k, e)
	pub := c.ScalarMulBaseEncoded(a)
	if got, ok, err := RecoverHEqualsDEdDSA(c, pub, Sig{R: rEnc, S: s, MsgHash: e}, cand); ok || err != nil {
		t.Fatalf("k=h recovered %x from an EdDSA sig whose nonce != candidate (ok=%v err=%v)", got, ok, err)
	}
}

func TestHEqualsDRecoversEdDSAKEqualsNegC(t *testing.T) {
	c := eddsa.Ed25519
	a := eddsaScalar(c, 1341)
	cand := eddsaScalar(c, 1342)
	e := eddsaScalar(c, 1343)
	negC := new(big.Int).Sub(c.Order(), cand)
	rEnc, s := signEdDSA(c, a, negC, e)
	pub := c.ScalarMulBaseEncoded(a)

	got, ok, err := RecoverHEqualsDEdDSA(c, pub, Sig{R: rEnc, S: s, MsgHash: e}, cand)
	if err != nil || !ok {
		t.Fatalf("EdDSA k==−c recovery: ok=%v err=%v", ok, err)
	}
	want := make([]byte, c.EncodingLen())
	a.FillBytes(want)
	if !bytesEqual(got, want) {
		t.Fatalf("recovered %x, want %x", got, want)
	}
}

func TestHEqualsDRecoversRawOddYSchnorr(t *testing.T) {
	c := curve.Secp256k1
	d := oddYKey(c, testScalar(c, 1331))
	m := testScalar(c, 1332)
	r, s := signSchnorrRaw(c, d, m, m)
	dCanon, _ := c.EvenYCanonical(d)
	want := make([]byte, c.FieldBytes())
	dCanon.FillBytes(want)
	got, ok, err := RecoverHEqualsDSchnorr(c, pubkeySchnorr(c, d), Sig{R: r, S: s, MsgHash: m}, false)
	if err != nil || !ok {
		t.Fatalf("raw odd-Y Schnorr k=h did not recover (ok=%v err=%v)", ok, err)
	}
	if !bytesEqual(got, want) {
		t.Fatalf("raw odd-Y Schnorr k=h recovered %x, want d_canon %x", got, want)
	}
}
