package smallnonce_test

import (
	"bytes"
	"math/big"
	"testing"

	"bn/internal/curve"
	"bn/internal/eddsa"
	"bn/internal/recover"
	"bn/internal/smallnonce"
	"bn/internal/testsig"
	v1 "bn/schemas/gen/go/biased_nonces/v1"
)

const secp256k1Code2 = int(v1.Curve_CURVE_SECP256K1)

func recSig(s testsig.Sig) recover.Sig {
	return recover.Sig{
		R:       new(big.Int).SetBytes(s.R),
		S:       new(big.Int).SetBytes(s.S),
		MsgHash: new(big.Int).SetBytes(s.MsgHash),
	}
}

func TestRecoverECDSARaw(t *testing.T) {
	const k = int64(5)
	keyed := testsig.ECDSANonceKey(t, 0xBEEF, k, 42)
	priv, ok, err := smallnonce.Recover(secp256k1Code2, v1.Algo_ALGO_ECDSA,
		keyed.Pubkey, big.NewInt(k), recSig(keyed.Sig), false)
	if err != nil || !ok {
		t.Fatalf("Recover = (ok=%v, err=%v), want a verified recovery", ok, err)
	}
	if !bytes.Equal(priv, keyed.Priv) {
		t.Fatalf("recovered %x, want %x", priv, keyed.Priv)
	}
}

func TestRecoverECDSANormalized(t *testing.T) {
	n := curve.Secp256k1.Order()
	const k = int64(7)
	keyed := testsig.ECDSANonceKey(t, 0xBEEF, k, 42)
	flipped := keyed.Sig
	sFlip := new(big.Int).Sub(n, new(big.Int).SetBytes(keyed.Sig.S))
	sb := make([]byte, curve.Secp256k1.FieldBytes())
	sFlip.FillBytes(sb)
	flipped.S = sb

	priv, ok, err := smallnonce.Recover(secp256k1Code2, v1.Algo_ALGO_ECDSA,
		keyed.Pubkey, big.NewInt(k), recSig(flipped), true)
	if err != nil || !ok {
		t.Fatalf("Recover (normalized) = (ok=%v, err=%v), want a verified recovery", ok, err)
	}
	if !bytes.Equal(priv, keyed.Priv) {
		t.Fatalf("recovered %x, want %x", priv, keyed.Priv)
	}
}

func TestRecoverSchnorrBothParities(t *testing.T) {
	sawEven, sawOdd := false, false
	for k := int64(2); k <= 16; k++ {
		keyed := testsig.SchnorrNonceKey(t, 0xC0DE, k, 7)
		if curve.Secp256k1.ScalarMulGenerator(big.NewInt(k)).Y.Bit(0) == 0 {
			sawEven = true
		} else {
			sawOdd = true
		}
		priv, ok, err := smallnonce.Recover(secp256k1Code2, v1.Algo_ALGO_SCHNORR,
			keyed.Pubkey, big.NewInt(k), recSig(keyed.Sig), false)
		if err != nil {
			t.Fatalf("k=%d: Recover: %v", k, err)
		}
		if !ok || !bytes.Equal(priv, keyed.Priv) {
			t.Fatalf("k=%d: recovered (ok=%v) %x, want even-Y canonical %x", k, ok, priv, keyed.Priv)
		}
	}
	if !sawEven || !sawOdd {
		t.Fatalf("sweep did not cover both parities (even=%v odd=%v)", sawEven, sawOdd)
	}
}

func TestRecoverEdDSA(t *testing.T) {
	const k = int64(9)
	keyed := testsig.EdDSANonceKey(t, 0xA, k, 3)
	priv, ok, err := smallnonce.Recover(int(eddsa.Ed25519), v1.Algo_ALGO_ECDSA,
		keyed.Pubkey, big.NewInt(k), recSig(keyed.Sig), false)
	if err != nil || !ok {
		t.Fatalf("Recover (EdDSA) = (ok=%v, err=%v), want a verified recovery", ok, err)
	}
	if !bytes.Equal(priv, keyed.Priv) {
		t.Fatalf("recovered %x, want %x", priv, keyed.Priv)
	}
}

func TestRecoverEdDSANearOrderNonce(t *testing.T) {
	c := eddsa.Ed25519
	L := c.Order()
	w := c.EncodingLen()
	enc := func(x *big.Int) []byte { b := make([]byte, w); x.FillBytes(b); return b }

	a := big.NewInt(0xABCD1234)
	e := big.NewInt(0x777)
	const j = int64(9)
	nu := new(big.Int).Sub(L, big.NewInt(j))
	s := new(big.Int).Mod(new(big.Int).Add(nu, new(big.Int).Mul(e, a)), L)

	pubkey := c.ScalarMulBaseEncoded(a)
	sig := recSig(testsig.Sig{
		R:       c.ScalarMulBaseEncoded(nu),
		S:       enc(s),
		MsgHash: enc(e),
	})

	priv, ok, err := smallnonce.Recover(int(c), v1.Algo_ALGO_ECDSA, pubkey, big.NewInt(j), sig, false)
	if err != nil || !ok {
		t.Fatalf("Recover (near-order EdDSA) = (ok=%v, err=%v), want a verified recovery via ±k", ok, err)
	}
	if !bytes.Equal(priv, enc(a)) {
		t.Fatalf("recovered %x, want %x", priv, enc(a))
	}
}
