package recover

import (
	"bytes"
	"math/big"
	"testing"

	"bn/internal/curve"
	"bn/internal/eddsa"
)

func TestKeyFromScalarECDSA(t *testing.T) {
	for _, c := range []curve.Curve{curve.Secp256k1, curve.Secp256r1, curve.Secp384r1, curve.Secp521r1} {
		for _, d := range []int64{1, 2, 3, 4, 5, 123456789} {
			dB := big.NewInt(d)
			pub := c.SEC1Compress(c.ScalarMulGenerator(dB))
			priv, ok, err := KeyFromScalarECDSA(c, pub, dB)
			if err != nil || !ok {
				t.Fatalf("curve %d d=%d: KeyFromScalarECDSA ok=%v err=%v, want true/nil", c, d, ok, err)
			}
			want := make([]byte, c.FieldBytes())
			dB.FillBytes(want)
			if !bytes.Equal(priv, want) {
				t.Errorf("curve %d d=%d: priv=%x, want %x", c, d, priv, want)
			}
		}
		pub := c.SEC1Compress(c.ScalarMulGenerator(big.NewInt(7)))
		if _, ok, err := KeyFromScalarECDSA(c, pub, big.NewInt(8)); err != nil || ok {
			t.Errorf("curve %d: KeyFromScalarECDSA(pub(7), 8) ok=%v err=%v, want false/nil", c, ok, err)
		}
	}
}

func TestKeyFromScalarSchnorr(t *testing.T) {
	c := curve.Secp256k1
	for _, d := range []int64{1, 2, 3, 4, 5, 6, 7, 8} {
		dB := big.NewInt(d)
		q := c.ScalarMulGenerator(dB)
		pubX := make([]byte, c.FieldBytes())
		q.X.FillBytes(pubX)
		priv, ok, err := KeyFromScalarSchnorr(c, pubX, dB)
		if err != nil || !ok {
			t.Fatalf("d=%d: KeyFromScalarSchnorr ok=%v err=%v, want true/nil", d, ok, err)
		}
		got := c.ScalarMulGenerator(new(big.Int).SetBytes(priv))
		if got.Y.Bit(0) != 0 {
			t.Errorf("d=%d: returned key is odd-Y, want even-Y (BIP340)", d)
		}
		if got.X.Cmp(q.X) != 0 {
			t.Errorf("d=%d: returned key x mismatch", d)
		}
	}
}

func TestKeyFromScalarNearOrderTwin(t *testing.T) {
	for _, c := range []curve.Curve{curve.Secp256k1, curve.Secp256r1, curve.Secp384r1, curve.Secp521r1} {
		for _, kappa := range []int64{1, 2, 3, 123456789} {
			n := c.Order()
			d := new(big.Int).Sub(n, big.NewInt(kappa))
			pub := c.SEC1Compress(c.ScalarMulGenerator(d))
			priv, ok, err := KeyFromScalarECDSA(c, pub, big.NewInt(kappa))
			if err != nil || !ok {
				t.Fatalf("curve %d order−%d: KeyFromScalarECDSA ok=%v err=%v, want true/nil", c, kappa, ok, err)
			}
			want := make([]byte, c.FieldBytes())
			d.FillBytes(want)
			if !bytes.Equal(priv, want) {
				t.Errorf("curve %d order−%d: priv=%x, want the near-order key %x (second twin)", c, kappa, priv, want)
			}
		}
	}
	for _, ec := range []eddsa.Curve{eddsa.Ed25519, eddsa.Ed448} {
		for _, kappa := range []int64{1, 2, 123456789} {
			L := ec.Order()
			a := new(big.Int).Sub(L, big.NewInt(kappa))
			pub := ec.ScalarMulBaseEncoded(a)
			priv, ok, err := KeyFromScalarEdDSA(ec, pub, big.NewInt(kappa))
			if err != nil || !ok {
				t.Fatalf("curve %d L−%d: KeyFromScalarEdDSA ok=%v err=%v, want true/nil", ec, kappa, ok, err)
			}
			want := make([]byte, ec.EncodingLen())
			a.FillBytes(want)
			if !bytes.Equal(priv, want) {
				t.Errorf("curve %d L−%d: priv=%x, want the near-order scalar %x (second twin)", ec, kappa, priv, want)
			}
		}
	}
}

func TestKeyFromScalarEdDSA(t *testing.T) {
	for _, ec := range []eddsa.Curve{eddsa.Ed25519, eddsa.Ed448} {
		for _, a := range []int64{1, 2, 5, 123456789} {
			aB := big.NewInt(a)
			pub := ec.ScalarMulBaseEncoded(aB)
			priv, ok, err := KeyFromScalarEdDSA(ec, pub, aB)
			if err != nil || !ok {
				t.Fatalf("curve %d a=%d: KeyFromScalarEdDSA ok=%v err=%v, want true/nil", ec, a, ok, err)
			}
			if len(priv) != ec.EncodingLen() {
				t.Errorf("curve %d a=%d: priv len=%d, want %d", ec, a, len(priv), ec.EncodingLen())
			}
			if !bytes.Equal(ec.ScalarMulBaseEncoded(new(big.Int).SetBytes(priv)), pub) {
				t.Errorf("curve %d a=%d: recovered scalar does not reproduce pubkey", ec, a)
			}
		}
		pub := ec.ScalarMulBaseEncoded(big.NewInt(5))
		if _, ok, err := KeyFromScalarEdDSA(ec, pub, big.NewInt(6)); err != nil || ok {
			t.Errorf("curve %d: KeyFromScalarEdDSA(pub(5), 6) ok=%v err=%v, want false/nil", ec, ok, err)
		}
	}
}
