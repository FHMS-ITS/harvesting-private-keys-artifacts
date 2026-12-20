package testsig

import (
	"math/big"
	"sync/atomic"
	"testing"

	"bn/internal/curve"
	"bn/internal/eddsa"
)

type Sig struct {
	R, S, MsgHash []byte
}

var PrivKey = big.NewInt(0x1234567)

const nonceBase = 1 << 40

var nonceCtr int64

func nextNonce() int64 { return atomic.AddInt64(&nonceCtr, 1) }

func ECDSA(tb testing.TB, n int) []Sig {
	tb.Helper()
	out := make([]Sig, n)
	for i := range out {
		c := nextNonce()
		out[i] = signECDSA(tb, big.NewInt(nonceBase+c), big.NewInt(c))
	}
	return out
}

func ECDSANonce(tb testing.TB, k, h int64) Sig {
	tb.Helper()
	return signECDSA(tb, big.NewInt(k), big.NewInt(h))
}

type Keyed struct {
	Sig    Sig
	Priv   []byte
	Pubkey []byte
}

func ECDSANonceKey(tb testing.TB, d, k, h int64) Keyed {
	tb.Helper()
	c := curve.Secp256k1
	priv := big.NewInt(d)
	return Keyed{
		Sig:    signECDSAKey(tb, priv, big.NewInt(k), big.NewInt(h)),
		Priv:   fixedBytes(c, priv),
		Pubkey: c.SEC1Compress(c.ScalarMulGenerator(priv)),
	}
}

func SchnorrNonceKey(tb testing.TB, d, k, h int64) Keyed {
	tb.Helper()
	c := curve.Secp256k1
	n := c.Order()
	dCanon, pX := c.EvenYCanonical(big.NewInt(d))
	R := c.ScalarMulGenerator(big.NewInt(k))
	if R.Infinity {
		tb.Fatalf("testsig: degenerate Schnorr nonce k=%d (k·G is the point at infinity)", k)
	}
	kk := big.NewInt(k)
	if R.Y.Bit(0) != 0 {
		kk.Sub(n, kk)
		kk.Mod(kk, n)
	}
	e := c.Bip340Challenge(R.X, pX, big.NewInt(h))
	s := new(big.Int).Mul(e, dCanon)
	s.Add(s, kk)
	s.Mod(s, n)
	return Keyed{
		Sig:    sigBytes(c, R.X, s, big.NewInt(h)),
		Priv:   fixedBytes(c, dCanon),
		Pubkey: fixedBytes(c, pX),
	}
}

func SchnorrRawNonceKey(tb testing.TB, d, k, h int64, oddY bool) Keyed {
	tb.Helper()
	c := curve.Secp256k1
	n := c.Order()
	dCanon, pX := c.EvenYCanonical(big.NewInt(d))
	dRaw := new(big.Int).Set(dCanon)
	if oddY {
		dRaw.Sub(n, dCanon)
	}
	R := c.ScalarMulGenerator(big.NewInt(k))
	if R.Infinity {
		tb.Fatalf("testsig: degenerate Schnorr nonce k=%d (k·G is the point at infinity)", k)
	}
	e := c.Bip340Challenge(R.X, pX, big.NewInt(h))
	s := new(big.Int).Mul(e, dRaw)
	s.Add(s, big.NewInt(k))
	s.Mod(s, n)
	return Keyed{
		Sig:    sigBytes(c, R.X, s, big.NewInt(h)),
		Priv:   fixedBytes(c, dCanon),
		Pubkey: fixedBytes(c, pX),
	}
}

func EdDSANonceKey(tb testing.TB, a, k, e int64) Keyed {
	tb.Helper()
	c := eddsa.Ed25519
	w := c.EncodingLen()
	s := new(big.Int).Mul(big.NewInt(e), big.NewInt(a))
	s.Add(s, big.NewInt(k))
	s.Mod(s, c.Order())
	enc := func(x *big.Int) []byte {
		b := make([]byte, w)
		x.FillBytes(b)
		return b
	}
	return Keyed{
		Sig:    Sig{R: c.ScalarMulBaseEncoded(big.NewInt(k)), S: enc(s), MsgHash: enc(big.NewInt(e))},
		Priv:   enc(big.NewInt(a)),
		Pubkey: c.ScalarMulBaseEncoded(big.NewInt(a)),
	}
}

type EdDSAMsgSig struct {
	R, S, MsgHash, EddsaNonceHash, Pubkey, M []byte
}

func EdDSAMessage(tb testing.TB, ec eddsa.Curve, a, k int64, m []byte) EdDSAMsgSig {
	tb.Helper()
	w := ec.EncodingLen()
	rEnc := ec.ScalarMulBaseEncoded(big.NewInt(k))
	aEnc := ec.ScalarMulBaseEncoded(big.NewInt(a))
	e := ec.Challenge(rEnc, aEnc, m)
	s := new(big.Int).Mul(e, big.NewInt(a))
	s.Add(s, big.NewInt(k))
	s.Mod(s, ec.Order())
	sb, eb := make([]byte, w), make([]byte, w)
	s.FillBytes(sb)
	e.FillBytes(eb)
	return EdDSAMsgSig{
		R: rEnc, S: sb, MsgHash: eb,
		EddsaNonceHash: ec.DroppedPrefixNonce(m),
		Pubkey:         aEnc,
		M:              append([]byte(nil), m...),
	}
}

func ECDSANonceKeyBig(tb testing.TB, d int64, k *big.Int, h int64) Keyed {
	tb.Helper()
	c := curve.Secp256k1
	priv := big.NewInt(d)
	return Keyed{
		Sig:    signECDSAKey(tb, priv, k, big.NewInt(h)),
		Priv:   fixedBytes(c, priv),
		Pubkey: c.SEC1Compress(c.ScalarMulGenerator(priv)),
	}
}

func Schnorr(tb testing.TB, n int) []Sig {
	tb.Helper()
	out := make([]Sig, n)
	for i := range out {
		c := nextNonce()
		sig, _ := signSchnorr(tb, big.NewInt(nonceBase+c), big.NewInt(c))
		out[i] = sig
	}
	return out
}

func SchnorrNonce(tb testing.TB, k, h int64) (Sig, []byte) {
	tb.Helper()
	return signSchnorr(tb, big.NewInt(k), big.NewInt(h))
}

func signECDSA(tb testing.TB, k, h *big.Int) Sig {
	tb.Helper()
	return signECDSAKey(tb, PrivKey, k, h)
}

func signECDSAKey(tb testing.TB, d, k, h *big.Int) Sig {
	tb.Helper()
	c := curve.Secp256k1
	n := c.Order()
	R := c.ScalarMulGenerator(k)
	if R.Infinity {
		tb.Fatalf("testsig: degenerate ECDSA nonce k=%s (k·G is the point at infinity)", k)
	}
	r := new(big.Int).Mod(R.X, n)
	kinv := new(big.Int).ModInverse(k, n)
	if r.Sign() == 0 || kinv == nil {
		tb.Fatalf("testsig: degenerate ECDSA signing inputs (k=%s, r=%s)", k, r)
	}
	s := new(big.Int).Mul(r, d)
	s.Add(s, h)
	s.Mul(s, kinv)
	s.Mod(s, n)
	return sigBytes(c, r, s, h)
}

func fixedBytes(c curve.Curve, x *big.Int) []byte {
	out := make([]byte, c.FieldBytes())
	x.FillBytes(out)
	return out
}

func signSchnorr(tb testing.TB, kRaw, h *big.Int) (Sig, []byte) {
	tb.Helper()
	c := curve.Secp256k1
	n := c.Order()
	dCanon, pX := c.EvenYCanonical(PrivKey)
	R := c.ScalarMulGenerator(kRaw)
	if R.Infinity {
		tb.Fatalf("testsig: degenerate Schnorr nonce k=%s (k·G is the point at infinity)", kRaw)
	}
	k := new(big.Int).Set(kRaw)
	if R.Y.Bit(0) != 0 {
		k.Sub(n, k)
		k.Mod(k, n)
	}
	r := R.X
	e := c.Bip340Challenge(r, pX, h)
	s := new(big.Int).Mul(e, dCanon)
	s.Add(s, k)
	s.Mod(s, n)
	pXBytes := make([]byte, c.FieldBytes())
	pX.FillBytes(pXBytes)
	return sigBytes(c, r, s, h), pXBytes
}

func sigBytes(c curve.Curve, r, s, h *big.Int) Sig {
	w := c.FieldBytes()
	rb, sb, hb := make([]byte, w), make([]byte, w), make([]byte, w)
	r.FillBytes(rb)
	s.FillBytes(sb)
	h.FillBytes(hb)
	return Sig{R: rb, S: sb, MsgHash: hb}
}
