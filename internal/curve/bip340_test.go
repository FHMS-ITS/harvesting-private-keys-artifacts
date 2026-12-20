package curve

import (
	"math/big"
	"testing"
)

func TestBip340ChallengeMatchesIndependentReference(t *testing.T) {
	c := Secp256k1
	got := c.Bip340Challenge(big.NewInt(1), big.NewInt(2), big.NewInt(3))
	want, _ := new(big.Int).SetString(
		"5a5b4a544c77e6c3cef2dd7d39a2988bf74197b5edf473d81f4b5f1561c88ad", 16)
	if got.Cmp(want) != 0 {
		t.Fatalf("Bip340Challenge(1,2,3) = %x, want %x", got, want)
	}
}

func TestEvenYCanonicalForcesEvenY(t *testing.T) {
	for _, c := range All {
		c := c
		n := c.Order()
		for _, seed := range []int64{1, 2, 3, 7, 42} {
			d := new(big.Int).Mod(big.NewInt(seed*1000+1), n)
			if d.Sign() == 0 {
				continue
			}
			dCanon, pX := c.EvenYCanonical(d)
			q := c.ScalarMulGenerator(dCanon)
			if q.Y.Bit(0) != 0 {
				t.Errorf("curve %d seed %d: canonical key has odd Y", c, seed)
			}
			if q.X.Cmp(pX) != 0 {
				t.Errorf("curve %d seed %d: returned pX %x != canonical x %x", c, seed, pX, q.X)
			}
			if dCanon.Cmp(d) != 0 && dCanon.Cmp(new(big.Int).Sub(n, d)) != 0 {
				t.Errorf("curve %d seed %d: dCanon is neither d nor n−d", c, seed)
			}
		}
	}
}
