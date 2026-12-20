package curve

import (
	"math/big"
	"testing"
)

var curveName = map[Curve]string{
	Secp256k1:       "secp256k1",
	Secp256r1:       "secp256r1_p256",
	Secp384r1:       "secp384r1_p384",
	Secp521r1:       "secp521r1_p521",
	BrainpoolP256r1: "brainpoolP256r1",
	BrainpoolP384r1: "brainpoolP384r1",
	BrainpoolP512r1: "brainpoolP512r1",
}

func repScalar(c Curve) *big.Int {
	n := c.Order()
	pat := make([]byte, (n.BitLen()+7)/8)
	for i := range pat {
		pat[i] = 0xA5
	}
	return new(big.Int).Mod(new(big.Int).SetBytes(pat), n)
}

func TestScalarMulGeneratorMatchesAffineReference(t *testing.T) {
	fixedA := mustHex("9E3779B97F4A7C15F39CC0605CEDC8341082276BF3A27251F86C6A11D0C18E95BADC0FFEE0DDF00D")
	fixedB := mustHex("0123456789ABCDEFFEDCBA98765432100F1E2D3C4B5A69788796A5B4C3D2E1F00DEADBEEFCAFEF00D")

	for _, c := range All {
		n := c.Order()
		scalars := []*big.Int{
			big.NewInt(0),
			big.NewInt(1),
			big.NewInt(2),
			big.NewInt(3),
			new(big.Int).Sub(n, big.NewInt(1)),
			new(big.Int).Set(n),
			new(big.Int).Add(n, big.NewInt(1)),
			repScalar(c),
			new(big.Int).Mod(fixedA, n),
			new(big.Int).Mod(fixedB, n),
		}
		for _, k := range scalars {
			want := c.scalarMul(c.Generator(), k)
			got := c.ScalarMulGenerator(k)
			if !got.Equal(want) {
				t.Fatalf("%s k=%s: dispatch=%+v affine=%+v", curveName[c], k.String(), got, want)
			}
		}
	}
}
