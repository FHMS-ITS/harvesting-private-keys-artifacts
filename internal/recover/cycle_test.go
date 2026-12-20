package recover

import (
	"errors"
	"math/big"
	"testing"

	"bn/internal/curve"
)

func row(rhs int64, pairs ...int64) SparseRow {
	if len(pairs)%2 != 0 {
		panic("row: pairs must be (var, coeff) tuples")
	}
	coeffs := map[int]*big.Int{}
	for i := 0; i < len(pairs); i += 2 {
		coeffs[int(pairs[i])] = big.NewInt(pairs[i+1])
	}
	return SparseRow{Coeffs: coeffs, RHS: big.NewInt(rhs)}
}

func TestSolveModLinearFullRankUniqueSolution(t *testing.T) {
	mod := big.NewInt(97)
	rows := []SparseRow{
		row(8, 0, 2, 1, 3),
		row(9, 0, 1, 1, 4),
	}
	values, determined, err := SolveModLinear(rows, 2, mod)
	if err != nil {
		t.Fatalf("SolveModLinear: %v", err)
	}
	for v, want := range []int64{1, 2} {
		if !determined[v] {
			t.Fatalf("var %d: determined=false, want true", v)
		}
		if values[v].Int64() != want {
			t.Fatalf("var %d = %s, want %d", v, values[v], want)
		}
	}
}

func TestSolveModLinearRankDeficientLeavesFreeVar(t *testing.T) {
	mod := big.NewInt(97)
	rows := []SparseRow{
		row(3, 0, 1),
		row(5, 1, 1, 2, 1),
	}
	values, determined, err := SolveModLinear(rows, 3, mod)
	if err != nil {
		t.Fatalf("SolveModLinear: %v", err)
	}
	if !determined[0] || values[0].Int64() != 3 {
		t.Fatalf("var 0: determined=%v value=%v, want true/3", determined[0], values[0])
	}
	if determined[1] {
		t.Fatalf("var 1: determined=true, want false (depends on free var 2)")
	}
	if determined[2] {
		t.Fatalf("var 2: determined=true, want false (free)")
	}
}

func TestSolveModLinearInconsistentErrors(t *testing.T) {
	mod := big.NewInt(97)
	rows := []SparseRow{
		row(1, 0, 1, 1, 1),
		row(2, 0, 1, 1, 1),
	}
	_, _, err := SolveModLinear(rows, 2, mod)
	if err == nil {
		t.Fatal("SolveModLinear: want error on inconsistent system, got nil")
	}
	if !errors.Is(err, ErrInconsistentSystem) {
		t.Fatalf("SolveModLinear: error %v, want errors.Is ErrInconsistentSystem", err)
	}
}

func TestSolveModLinearLargePrimeRoundTrip(t *testing.T) {
	n := curve.Secp256k1.Order()
	want := []*big.Int{big.NewInt(0x1234567), big.NewInt(0x89abcdef), big.NewInt(0x55)}
	coeffSeeds := [][]int64{{3, 5, 7}, {11, 2, 9}, {4, 13, 6}}
	var rows []SparseRow
	for _, cs := range coeffSeeds {
		coeffs := map[int]*big.Int{}
		rhs := big.NewInt(0)
		for v, c := range cs {
			coeffs[v] = big.NewInt(c)
			term := new(big.Int).Mul(big.NewInt(c), want[v])
			rhs.Add(rhs, term)
		}
		rhs.Mod(rhs, n)
		rows = append(rows, SparseRow{Coeffs: coeffs, RHS: rhs})
	}
	values, determined, err := SolveModLinear(rows, 3, n)
	if err != nil {
		t.Fatalf("SolveModLinear: %v", err)
	}
	for v := range want {
		if !determined[v] {
			t.Fatalf("var %d: determined=false, want true", v)
		}
		if values[v].Cmp(want[v]) != 0 {
			t.Fatalf("var %d = %s, want %s", v, values[v], want[v])
		}
	}
}
