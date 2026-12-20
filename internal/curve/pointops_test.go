package curve

import (
	"math/big"
	"testing"
)

func TestAddMatchesScalarMul(t *testing.T) {
	for _, c := range All {
		n := c.Order()
		mul := c.ScalarMulGenerator
		nm3 := new(big.Int).Sub(n, big.NewInt(3))
		cases := [][2]*big.Int{
			{big.NewInt(1), big.NewInt(2)},
			{big.NewInt(7), big.NewInt(7)},
			{big.NewInt(5), big.NewInt(0)},
			{big.NewInt(0), big.NewInt(5)},
			{big.NewInt(3), nm3},
		}
		for _, ab := range cases {
			a, b := ab[0], ab[1]
			got := c.Add(mul(a), mul(b))
			want := mul(new(big.Int).Add(a, b))
			if !got.Equal(want) {
				t.Fatalf("%s: (%s·G)+(%s·G) = %+v, want (%s+%s)·G = %+v",
					curveName[c], a, b, got, a, b, want)
			}
		}
	}
}

func TestNegateInvertsPoints(t *testing.T) {
	for _, c := range All {
		n := c.Order()
		mul := c.ScalarMulGenerator
		for _, a := range []*big.Int{big.NewInt(1), big.NewInt(2), big.NewInt(123456789)} {
			p := mul(a)
			neg := c.Negate(p)
			if want := mul(new(big.Int).Sub(n, a)); !neg.Equal(want) {
				t.Fatalf("%s: −(%s·G) = %+v, want (n−%s)·G = %+v", curveName[c], a, neg, a, want)
			}
			if sum := c.Add(p, neg); !sum.Infinity {
				t.Fatalf("%s: (%s·G) + −(%s·G) = %+v, want ∞", curveName[c], a, a, sum)
			}
		}
		if negInf := c.Negate(Point{Infinity: true}); !negInf.Infinity {
			t.Fatalf("%s: −∞ = %+v, want ∞", curveName[c], negInf)
		}
	}
}
