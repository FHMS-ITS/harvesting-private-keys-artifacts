package recover

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"encoding/binary"
	"math/big"
	"testing"

	"bn/internal/curve"
	"bn/internal/eddsa"
)

func testScalar(c curve.Curve, seed uint64) *big.Int {
	var buf [8]byte
	binary.BigEndian.PutUint64(buf[:], seed)
	digest := sha256.Sum256(buf[:])
	raw := new(big.Int).SetBytes(digest[:])
	n := c.Order()
	nMinus1 := new(big.Int).Sub(n, big.NewInt(1))
	raw.Mod(raw, nMinus1)
	raw.Add(raw, big.NewInt(1))
	return raw
}

func sign(c curve.Curve, d, k, m *big.Int) (r, s *big.Int) {
	n := c.Order()
	r = new(big.Int).Mod(c.ScalarMulGenerator(k).X, n)
	kInv := new(big.Int).ModInverse(k, n)
	rd := new(big.Int).Mul(r, d)
	s = new(big.Int).Add(m, rd)
	s.Mul(s, kInv)
	s.Mod(s, n)
	return r, s
}

func pubkey(c curve.Curve, d *big.Int) []byte {
	return c.SEC1Compress(c.ScalarMulGenerator(d))
}

func TestRecoversPlantedDupNonceK256(t *testing.T) {
	c := curve.Secp256k1
	d := testScalar(c, 1001)
	k := testScalar(c, 1002)
	m1 := testScalar(c, 1003)
	m2 := testScalar(c, 1004)

	r1, s1 := sign(c, d, k, m1)
	r2, s2 := sign(c, d, k, m2)
	if r1.Cmp(r2) != 0 {
		t.Fatal("planted signatures must share r")
	}

	priv, ok, err := RecoverDupNonce(c, pubkey(c, d),
		Sig{R: r1, S: s1, MsgHash: m1}, Sig{R: r2, S: s2, MsgHash: m2}, false)
	if err != nil {
		t.Fatalf("RecoverDupNonce: %v", err)
	}
	if !ok {
		t.Fatal("expected recovery, got ok=false")
	}
	want := make([]byte, c.FieldBytes())
	d.FillBytes(want)
	if !bytesEqual(priv, want) {
		t.Fatalf("recovered %x, want %x", priv, want)
	}
}

func TestRecoversPlantedDupNonceAllCurves(t *testing.T) {
	for _, c := range curve.All {
		c := c
		d := testScalar(c, 1011)
		k := testScalar(c, 1012)
		m1 := testScalar(c, 1013)
		m2 := testScalar(c, 1014)
		r1, s1 := sign(c, d, k, m1)
		r2, s2 := sign(c, d, k, m2)
		priv, ok, err := RecoverDupNonce(c, pubkey(c, d),
			Sig{R: r1, S: s1, MsgHash: m1}, Sig{R: r2, S: s2, MsgHash: m2}, false)
		if err != nil || !ok {
			t.Errorf("curve %d: ok=%v err=%v", c, ok, err)
			continue
		}
		want := make([]byte, c.FieldBytes())
		d.FillBytes(want)
		if !bytesEqual(priv, want) {
			t.Errorf("curve %d: recovered %x, want %x", c, priv, want)
		}
	}
}

func TestRecoversLowSWhenSFlipped(t *testing.T) {
	c := curve.Secp256k1
	d := testScalar(c, 1021)
	k := testScalar(c, 1022)
	m1 := testScalar(c, 1023)
	m2 := testScalar(c, 1024)
	r1, s1 := sign(c, d, k, m1)
	r2, s2 := sign(c, d, k, m2)
	s2flipped := new(big.Int).Sub(c.Order(), s2)

	if _, ok, _ := RecoverDupNonce(c, pubkey(c, d),
		Sig{R: r1, S: s1, MsgHash: m1}, Sig{R: r2, S: s2flipped, MsgHash: m2}, false); ok {
		t.Fatal("raw recovery should fail on a flipped s")
	}
	priv, ok, err := RecoverDupNonce(c, pubkey(c, d),
		Sig{R: r1, S: s1, MsgHash: m1}, Sig{R: r2, S: s2flipped, MsgHash: m2}, true)
	if err != nil || !ok {
		t.Fatalf("low_s recovery: ok=%v err=%v", ok, err)
	}
	want := make([]byte, c.FieldBytes())
	d.FillBytes(want)
	if !bytesEqual(priv, want) {
		t.Fatalf("recovered %x, want %x", priv, want)
	}
}

func TestNoRecoveryWhenNotAGenuineReuse(t *testing.T) {
	c := curve.Secp256k1
	d := testScalar(c, 1031)
	k := testScalar(c, 1032)
	m1 := testScalar(c, 1033)
	m2 := testScalar(c, 1034)
	r1, s1 := sign(c, d, k, m1)
	bogusS2 := new(big.Int).Add(s1, big.NewInt(1))

	if _, ok, err := RecoverDupNonce(c, pubkey(c, d),
		Sig{R: r1, S: s1, MsgHash: m1}, Sig{R: r1, S: bogusS2, MsgHash: m2}, false); ok || err != nil {
		t.Fatalf("expected no recovery, got ok=%v err=%v", ok, err)
	}
}

func TestPlantedSignaturesAreGenuineECDSA(t *testing.T) {
	c := curve.Secp256r1
	d := testScalar(c, 1041)
	k := testScalar(c, 1042)
	m := testScalar(c, 1043)
	r, s := sign(c, d, k, m)

	x, y := elliptic.P256().ScalarBaseMult(d.Bytes())
	pub := &ecdsa.PublicKey{Curve: elliptic.P256(), X: x, Y: y}
	if !ecdsa.Verify(pub, m.Bytes(), r, s) {
		t.Fatal("planted signature does not verify under crypto/ecdsa")
	}
}

func TestRecoversPlantedKEqualsDK256(t *testing.T) {
	c := curve.Secp256k1
	d := testScalar(c, 1051)
	m := testScalar(c, 1052)
	r, s := sign(c, d, d, m)

	priv, ok, err := RecoverKEqualsD(c, pubkey(c, d), Sig{R: r, S: s, MsgHash: m})
	if err != nil {
		t.Fatalf("RecoverKEqualsD: %v", err)
	}
	if !ok {
		t.Fatal("expected recovery, got ok=false")
	}
	want := make([]byte, c.FieldBytes())
	d.FillBytes(want)
	if !bytesEqual(priv, want) {
		t.Fatalf("recovered %x, want %x", priv, want)
	}
}

func TestRecoverKEqualsDAllCurves(t *testing.T) {
	for _, c := range curve.All {
		c := c
		d := testScalar(c, 1061)
		m := testScalar(c, 1062)
		r, s := sign(c, d, d, m)
		priv, ok, err := RecoverKEqualsD(c, pubkey(c, d), Sig{R: r, S: s, MsgHash: m})
		if err != nil || !ok {
			t.Errorf("curve %d: ok=%v err=%v", c, ok, err)
			continue
		}
		want := make([]byte, c.FieldBytes())
		d.FillBytes(want)
		if !bytesEqual(priv, want) {
			t.Errorf("curve %d: recovered %x, want %x", c, priv, want)
		}
	}
}

func TestRecoverKEqualsDFastFilterRejectsNonKEqualD(t *testing.T) {
	c := curve.Secp256k1
	d := testScalar(c, 1071)
	k := testScalar(c, 1072)
	m := testScalar(c, 1073)
	r, s := sign(c, d, k, m)

	priv, ok, err := RecoverKEqualsD(c, pubkey(c, d), Sig{R: r, S: s, MsgHash: m})
	if ok || err != nil || priv != nil {
		t.Fatalf("expected no recovery, got priv=%x ok=%v err=%v", priv, ok, err)
	}
}

func TestRecoverKEqualsDLowSFlip(t *testing.T) {
	c := curve.Secp256k1
	d := testScalar(c, 1081)
	m := testScalar(c, 1082)
	r, s := sign(c, d, d, m)
	sFlipped := new(big.Int).Sub(c.Order(), s)

	priv, ok, err := RecoverKEqualsD(c, pubkey(c, d), Sig{R: r, S: sFlipped, MsgHash: m})
	if err != nil || !ok {
		t.Fatalf("low_s / k==−d recovery: ok=%v err=%v", ok, err)
	}
	want := make([]byte, c.FieldBytes())
	d.FillBytes(want)
	if !bytesEqual(priv, want) {
		t.Fatalf("recovered %x, want %x", priv, want)
	}
}

func TestRecoverKEqualsDRejectsCoincidentalRMatch(t *testing.T) {
	c := curve.Secp256k1
	d := testScalar(c, 1091)
	qx := new(big.Int).Mod(c.ScalarMulGenerator(d).X, c.Order())
	s := testScalar(c, 1092)
	m := testScalar(c, 1093)

	priv, ok, err := RecoverKEqualsD(c, pubkey(c, d), Sig{R: qx, S: s, MsgHash: m})
	if ok || err != nil || priv != nil {
		t.Fatalf("expected verification to reject, got priv=%x ok=%v err=%v", priv, ok, err)
	}
}

func TestRecoverKEqualsDRawKEqualsNegD(t *testing.T) {
	c := curve.Secp256k1
	d := testScalar(c, 1094)
	m := testScalar(c, 1095)
	negD := new(big.Int).Sub(c.Order(), d)
	r, s := sign(c, d, negD, m)

	priv, ok, err := RecoverKEqualsD(c, pubkey(c, d), Sig{R: r, S: s, MsgHash: m})
	if err != nil || !ok {
		t.Fatalf("raw k==−d recovery: ok=%v err=%v", ok, err)
	}
	want := make([]byte, c.FieldBytes())
	d.FillBytes(want)
	if !bytesEqual(priv, want) {
		t.Fatalf("recovered %x, want %x", priv, want)
	}
}

func TestRecoverKEqualsQxECDSA(t *testing.T) {
	c := curve.Secp256k1
	d := testScalar(c, 1401)
	m := testScalar(c, 1402)
	qx := new(big.Int).Mod(c.ScalarMulGenerator(d).X, c.Order())
	r, s := sign(c, d, qx, m)
	priv, ok, err := RecoverKEqualsQx(c, pubkey(c, d), Sig{R: r, S: s, MsgHash: m})
	if err != nil || !ok {
		t.Fatalf("k==qx recovery: ok=%v err=%v", ok, err)
	}
	want := make([]byte, c.FieldBytes())
	d.FillBytes(want)
	if !bytesEqual(priv, want) {
		t.Fatalf("recovered %x, want %x", priv, want)
	}
}

func TestRecoverKEqualsQxECDSANegated(t *testing.T) {
	c := curve.Secp256k1
	d := testScalar(c, 1403)
	m := testScalar(c, 1404)
	qx := new(big.Int).Mod(c.ScalarMulGenerator(d).X, c.Order())
	negQx := new(big.Int).Sub(c.Order(), qx)
	r, s := sign(c, d, negQx, m)
	priv, ok, err := RecoverKEqualsQx(c, pubkey(c, d), Sig{R: r, S: s, MsgHash: m})
	if err != nil || !ok {
		t.Fatalf("k==-qx recovery: ok=%v err=%v", ok, err)
	}
	want := make([]byte, c.FieldBytes())
	d.FillBytes(want)
	if !bytesEqual(priv, want) {
		t.Fatalf("recovered %x, want %x", priv, want)
	}
}

func TestRecoverKEqualsQyECDSA(t *testing.T) {
	c := curve.Secp256k1
	d := testScalar(c, 1405)
	m := testScalar(c, 1406)
	qy := new(big.Int).Mod(c.ScalarMulGenerator(d).Y, c.Order())
	r, s := sign(c, d, qy, m)
	priv, ok, err := RecoverKEqualsQy(c, pubkey(c, d), Sig{R: r, S: s, MsgHash: m})
	if err != nil || !ok {
		t.Fatalf("k==qy recovery: ok=%v err=%v", ok, err)
	}
	want := make([]byte, c.FieldBytes())
	d.FillBytes(want)
	if !bytesEqual(priv, want) {
		t.Fatalf("recovered %x, want %x", priv, want)
	}
}

func TestRecoverKEqualsQxSchnorr(t *testing.T) {
	c := curve.Secp256k1
	d := testScalar(c, 1411)
	m := testScalar(c, 1412)
	pubX := pubkeySchnorr(c, d)
	qx := new(big.Int).SetBytes(pubX)
	r, s := signSchnorr(c, d, qx, m)
	priv, ok, err := RecoverKEqualsQxSchnorr(c, pubX, Sig{R: r, S: s, MsgHash: m}, true)
	if err != nil || !ok {
		t.Fatalf("Schnorr k==qx recovery: ok=%v err=%v", ok, err)
	}
	dCanon, _ := c.EvenYCanonical(d)
	want := make([]byte, c.FieldBytes())
	dCanon.FillBytes(want)
	if !bytesEqual(priv, want) {
		t.Fatalf("recovered %x, want %x", priv, want)
	}
}

func TestRecoverKEqualsQySchnorr(t *testing.T) {
	c := curve.Secp256k1
	d := testScalar(c, 1413)
	m := testScalar(c, 1414)
	pubX := pubkeySchnorr(c, d)
	comp := append([]byte{0x02}, pubX...)
	q, err := c.SEC1Decompress(comp)
	if err != nil {
		t.Fatalf("lift pubX: %v", err)
	}
	r, s := signSchnorr(c, d, q.Y, m)
	priv, ok, err := RecoverKEqualsQySchnorr(c, pubX, Sig{R: r, S: s, MsgHash: m}, true)
	if err != nil || !ok {
		t.Fatalf("Schnorr k==qy recovery: ok=%v err=%v", ok, err)
	}
	dCanon, _ := c.EvenYCanonical(d)
	want := make([]byte, c.FieldBytes())
	dCanon.FillBytes(want)
	if !bytesEqual(priv, want) {
		t.Fatalf("recovered %x, want %x", priv, want)
	}
}

func signSchnorr(c curve.Curve, d, k, m *big.Int) (r, s *big.Int) {
	n := c.Order()
	dCanon, pX := c.EvenYCanonical(d)
	rPoint := c.ScalarMulGenerator(k)
	kEff := new(big.Int).Set(k)
	if rPoint.Y.Bit(0) == 1 {
		kEff.Sub(n, k)
	}
	r = new(big.Int).Set(rPoint.X)
	e := c.Bip340Challenge(r, pX, m)
	ed := new(big.Int).Mul(e, dCanon)
	s = new(big.Int).Add(kEff, ed)
	s.Mod(s, n)
	return r, s
}

func pubkeySchnorr(c curve.Curve, d *big.Int) []byte {
	_, pX := c.EvenYCanonical(d)
	out := make([]byte, c.FieldBytes())
	pX.FillBytes(out)
	return out
}

func TestRecoversPlantedDupNonceSchnorrK256(t *testing.T) {
	c := curve.Secp256k1
	d := testScalar(c, 1101)
	k := testScalar(c, 1102)
	m1 := testScalar(c, 1103)
	m2 := testScalar(c, 1104)

	r1, s1 := signSchnorr(c, d, k, m1)
	r2, s2 := signSchnorr(c, d, k, m2)
	if r1.Cmp(r2) != 0 {
		t.Fatal("planted Schnorr signatures must share r")
	}

	dCanon, _ := c.EvenYCanonical(d)
	priv, ok, err := RecoverDupNonceSchnorr(c, pubkeySchnorr(c, d),
		Sig{R: r1, S: s1, MsgHash: m1}, Sig{R: r2, S: s2, MsgHash: m2}, true)
	if err != nil {
		t.Fatalf("RecoverDupNonceSchnorr: %v", err)
	}
	if !ok {
		t.Fatal("expected recovery, got ok=false")
	}
	want := make([]byte, c.FieldBytes())
	dCanon.FillBytes(want)
	if !bytesEqual(priv, want) {
		t.Fatalf("recovered %x, want %x", priv, want)
	}
}

func TestRecoversPlantedDupNonceSchnorrAllCurves(t *testing.T) {
	for _, c := range curve.All {
		c := c
		d := testScalar(c, 1111)
		k := testScalar(c, 1112)
		m1 := testScalar(c, 1113)
		m2 := testScalar(c, 1114)
		r1, s1 := signSchnorr(c, d, k, m1)
		r2, s2 := signSchnorr(c, d, k, m2)
		priv, ok, err := RecoverDupNonceSchnorr(c, pubkeySchnorr(c, d),
			Sig{R: r1, S: s1, MsgHash: m1}, Sig{R: r2, S: s2, MsgHash: m2}, true)
		if err != nil || !ok {
			t.Errorf("curve %d: ok=%v err=%v", c, ok, err)
			continue
		}
		dCanon, _ := c.EvenYCanonical(d)
		want := make([]byte, c.FieldBytes())
		dCanon.FillBytes(want)
		if !bytesEqual(priv, want) {
			t.Errorf("curve %d: recovered %x, want %x", c, priv, want)
		}
	}
}

func TestNoRecoveryWhenNotAGenuineReuseSchnorr(t *testing.T) {
	c := curve.Secp256k1
	d := testScalar(c, 1121)
	k := testScalar(c, 1122)
	m1 := testScalar(c, 1123)
	m2 := testScalar(c, 1124)
	r1, s1 := signSchnorr(c, d, k, m1)
	bogusS2 := new(big.Int).Add(s1, big.NewInt(1))

	if _, ok, err := RecoverDupNonceSchnorr(c, pubkeySchnorr(c, d),
		Sig{R: r1, S: s1, MsgHash: m1}, Sig{R: r1, S: bogusS2, MsgHash: m2}, true); ok || err != nil {
		t.Fatalf("expected no recovery, got ok=%v err=%v", ok, err)
	}
}

func TestRecoversPlantedKEqualsDSchnorrK256(t *testing.T) {
	c := curve.Secp256k1
	d := testScalar(c, 1131)
	m := testScalar(c, 1132)
	r, s := signSchnorr(c, d, d, m)

	priv, ok, err := RecoverKEqualsDSchnorr(c, pubkeySchnorr(c, d), Sig{R: r, S: s, MsgHash: m}, true)
	if err != nil {
		t.Fatalf("RecoverKEqualsDSchnorr: %v", err)
	}
	if !ok {
		t.Fatal("expected recovery, got ok=false")
	}
	dCanon, _ := c.EvenYCanonical(d)
	want := make([]byte, c.FieldBytes())
	dCanon.FillBytes(want)
	if !bytesEqual(priv, want) {
		t.Fatalf("recovered %x, want %x", priv, want)
	}
}

func TestRecoverKEqualsDSchnorrAllCurves(t *testing.T) {
	for _, c := range curve.All {
		c := c
		d := testScalar(c, 1141)
		m := testScalar(c, 1142)
		r, s := signSchnorr(c, d, d, m)
		priv, ok, err := RecoverKEqualsDSchnorr(c, pubkeySchnorr(c, d), Sig{R: r, S: s, MsgHash: m}, true)
		if err != nil || !ok {
			t.Errorf("curve %d: ok=%v err=%v", c, ok, err)
			continue
		}
		dCanon, _ := c.EvenYCanonical(d)
		want := make([]byte, c.FieldBytes())
		dCanon.FillBytes(want)
		if !bytesEqual(priv, want) {
			t.Errorf("curve %d: recovered %x, want %x", c, priv, want)
		}
	}
}

func TestRecoverKEqualsDSchnorrRejectsCoincidentalRMatch(t *testing.T) {
	c := curve.Secp256k1
	d := testScalar(c, 1151)
	pubX := pubkeySchnorr(c, d)
	rx := new(big.Int).SetBytes(pubX)
	s := testScalar(c, 1152)
	m := testScalar(c, 1153)

	priv, ok, err := RecoverKEqualsDSchnorr(c, pubX, Sig{R: rx, S: s, MsgHash: m}, true)
	if ok || err != nil || priv != nil {
		t.Fatalf("expected verification to reject, got priv=%x ok=%v err=%v", priv, ok, err)
	}
}

func signSchnorrRaw(c curve.Curve, d, k, m *big.Int) (r, s *big.Int) {
	n := c.Order()
	_, pX := c.EvenYCanonical(d)
	r = new(big.Int).Set(c.ScalarMulGenerator(k).X)
	e := c.Bip340Challenge(r, pX, m)
	ed := new(big.Int).Mul(e, d)
	s = new(big.Int).Add(k, ed)
	s.Mod(s, n)
	return r, s
}

func oddYKey(c curve.Curve, d *big.Int) *big.Int {
	if c.ScalarMulGenerator(d).Y.Bit(0) == 1 {
		return new(big.Int).Set(d)
	}
	return new(big.Int).Sub(c.Order(), d)
}

func TestRecoversRawSchnorrDupNonce(t *testing.T) {
	c := curve.Secp256k1
	d := oddYKey(c, testScalar(c, 1161))
	k := testScalar(c, 1162)
	m1 := testScalar(c, 1163)
	m2 := testScalar(c, 1164)
	r1, s1 := signSchnorrRaw(c, d, k, m1)
	r2, s2 := signSchnorrRaw(c, d, k, m2)

	if _, ok, _ := RecoverDupNonceSchnorr(c, pubkeySchnorr(c, d),
		Sig{R: r1, S: s1, MsgHash: m1}, Sig{R: r2, S: s2, MsgHash: m2}, true); ok {
		t.Fatal("normalized recovery should fail on a raw odd-Y source")
	}
	priv, ok, err := RecoverDupNonceSchnorr(c, pubkeySchnorr(c, d),
		Sig{R: r1, S: s1, MsgHash: m1}, Sig{R: r2, S: s2, MsgHash: m2}, false)
	if err != nil || !ok {
		t.Fatalf("raw recovery: ok=%v err=%v", ok, err)
	}
	dCanon, _ := c.EvenYCanonical(d)
	want := make([]byte, c.FieldBytes())
	dCanon.FillBytes(want)
	if !bytesEqual(priv, want) {
		t.Fatalf("recovered %x, want %x", priv, want)
	}
}

func TestRecoversRawSchnorrKEqualsD(t *testing.T) {
	c := curve.Secp256k1
	d := oddYKey(c, testScalar(c, 1171))
	m := testScalar(c, 1172)
	r, s := signSchnorrRaw(c, d, d, m)

	if _, ok, _ := RecoverKEqualsDSchnorr(c, pubkeySchnorr(c, d), Sig{R: r, S: s, MsgHash: m}, true); ok {
		t.Fatal("normalized recovery should fail on a raw odd-Y source")
	}
	priv, ok, err := RecoverKEqualsDSchnorr(c, pubkeySchnorr(c, d), Sig{R: r, S: s, MsgHash: m}, false)
	if err != nil || !ok {
		t.Fatalf("raw recovery: ok=%v err=%v", ok, err)
	}
	dCanon, _ := c.EvenYCanonical(d)
	want := make([]byte, c.FieldBytes())
	dCanon.FillBytes(want)
	if !bytesEqual(priv, want) {
		t.Fatalf("recovered %x, want %x", priv, want)
	}
}

func TestRecoversSchnorrKEqualsNegD(t *testing.T) {
	c := curve.Secp256k1
	dCanon, _ := c.EvenYCanonical(testScalar(c, 1181))
	m := testScalar(c, 1182)
	negD := new(big.Int).Sub(c.Order(), dCanon)
	r, s := signSchnorrRaw(c, dCanon, negD, m)

	priv, ok, err := RecoverKEqualsDSchnorr(c, pubkeySchnorr(c, dCanon), Sig{R: r, S: s, MsgHash: m}, false)
	if err != nil || !ok {
		t.Fatalf("Schnorr k==−d recovery: ok=%v err=%v", ok, err)
	}
	want := make([]byte, c.FieldBytes())
	dCanon.FillBytes(want)
	if !bytesEqual(priv, want) {
		t.Fatalf("recovered %x, want %x", priv, want)
	}
}

func TestRecoverKEqualsQxEdDSA(t *testing.T) {
	c := eddsa.Ed25519
	a := eddsaScalar(c, 1421)
	e := eddsaScalar(c, 1422)
	pub := c.ScalarMulBaseEncoded(a)
	qx, _, err := c.PubkeyAffine(pub)
	if err != nil {
		t.Fatalf("affine: %v", err)
	}
	rEnc, s := signEdDSA(c, a, qx, e)
	priv, ok, err := RecoverKEqualsQxEdDSA(c, pub, Sig{R: rEnc, S: s, MsgHash: e})
	if err != nil || !ok {
		t.Fatalf("EdDSA k==qx recovery: ok=%v err=%v", ok, err)
	}
	want := make([]byte, c.EncodingLen())
	a.FillBytes(want)
	if !bytesEqual(priv, want) {
		t.Fatalf("recovered %x, want %x", priv, want)
	}
}

func TestRecoverKEqualsQyEdDSA(t *testing.T) {
	c := eddsa.Ed25519
	a := eddsaScalar(c, 1423)
	e := eddsaScalar(c, 1424)
	pub := c.ScalarMulBaseEncoded(a)
	_, qy, err := c.PubkeyAffine(pub)
	if err != nil {
		t.Fatalf("affine: %v", err)
	}
	rEnc, s := signEdDSA(c, a, qy, e)
	priv, ok, err := RecoverKEqualsQyEdDSA(c, pub, Sig{R: rEnc, S: s, MsgHash: e})
	if err != nil || !ok {
		t.Fatalf("EdDSA k==qy recovery: ok=%v err=%v", ok, err)
	}
	want := make([]byte, c.EncodingLen())
	a.FillBytes(want)
	if !bytesEqual(priv, want) {
		t.Fatalf("recovered %x, want %x", priv, want)
	}
}

func TestRecoversEdDSAKEqualsNegA(t *testing.T) {
	c := eddsa.Ed25519
	a := eddsaScalar(c, 1201)
	e := eddsaScalar(c, 1202)
	negA := new(big.Int).Sub(c.Order(), a)
	rEnc, s := signEdDSA(c, a, negA, e)
	pub := c.ScalarMulBaseEncoded(a)

	priv, ok, err := RecoverKEqualsDEdDSA(c, pub, Sig{R: rEnc, S: s, MsgHash: e})
	if err != nil || !ok {
		t.Fatalf("EdDSA k==−a recovery: ok=%v err=%v", ok, err)
	}
	want := make([]byte, c.EncodingLen())
	a.FillBytes(want)
	if !bytesEqual(priv, want) {
		t.Fatalf("recovered %x, want %x", priv, want)
	}
}

func bytesEqual(a, b []byte) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}
