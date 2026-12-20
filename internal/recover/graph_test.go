package recover

import (
	"errors"
	"math/big"
	"math/rand"
	"testing"
)

func assertSameSolve(t *testing.T, rows []SparseRow, numVars int, mod *big.Int) {
	t.Helper()
	dv, dd, derr := SolveModLinear(rows, numVars, mod)
	gv, gd, gerr := SolveGraph(rows, numVars, mod)

	if (derr == nil) != (gerr == nil) {
		t.Fatalf("error mismatch: dense err=%v graph err=%v (numVars=%d rows=%s)", derr, gerr, numVars, dumpRows(rows))
	}
	if derr != nil {
		if errors.Is(derr, ErrInconsistentSystem) != errors.Is(gerr, ErrInconsistentSystem) {
			t.Fatalf("inconsistency class mismatch: dense=%v graph=%v (rows=%s)", derr, gerr, dumpRows(rows))
		}
		return
	}
	if len(gd) != numVars {
		t.Fatalf("graph determined len=%d want %d", len(gd), numVars)
	}
	for v := 0; v < numVars; v++ {
		if dd[v] != gd[v] {
			t.Fatalf("determined[%d] mismatch: dense=%v graph=%v (rows=%s)", v, dd[v], gd[v], dumpRows(rows))
		}
		if dd[v] {
			if dv[v] == nil || gv[v] == nil || dv[v].Cmp(gv[v]) != 0 {
				t.Fatalf("value[%d] mismatch: dense=%v graph=%v (rows=%s)", v, dv[v], gv[v], dumpRows(rows))
			}
		}
	}
}

func dumpRows(rows []SparseRow) string {
	s := ""
	for _, r := range rows {
		s += "{"
		for v, c := range r.Coeffs {
			s += fmtInt(v) + ":" + c.String() + " "
		}
		s += "=" + r.RHS.String() + "} "
	}
	return s
}

func fmtInt(i int) string { return big.NewInt(int64(i)).String() }

func TestSolveGraphTreeUnderdetermined(t *testing.T) {
	mod := big.NewInt(97)
	rows := []SparseRow{row(0, 0, 1, 1, -1), row(0, 1, 1, 2, -1)}
	assertSameSolve(t, rows, 3, mod)
}

func TestSolveGraphSingleCycleDetermined(t *testing.T) {
	mod := big.NewInt(97)
	rows := []SparseRow{row(0, 0, 1, 1, -1), row(0, 1, 1, 2, -1), row(0, 2, 1, 0, -2)}
	assertSameSolve(t, rows, 3, mod)
}

func TestSolveGraphBalancedCycleUnderdetermined(t *testing.T) {
	mod := big.NewInt(97)
	rows := []SparseRow{row(0, 0, 1, 1, -1), row(0, 1, 1, 2, -1), row(0, 2, 1, 0, -1)}
	assertSameSolve(t, rows, 3, mod)
}

func TestSolveGraphParallelEdges(t *testing.T) {
	mod := big.NewInt(97)
	rows := []SparseRow{row(8, 0, 2, 1, 3), row(9, 0, 5, 1, 3)}
	assertSameSolve(t, rows, 2, mod)
}

func TestSolveGraphParallelEdgesInconsistent(t *testing.T) {
	mod := big.NewInt(97)
	rows := []SparseRow{row(8, 0, 2, 1, 3), row(9, 0, 2, 1, 3)}
	assertSameSolve(t, rows, 2, mod)
}

func TestSolveGraphUnaryPin(t *testing.T) {
	mod := big.NewInt(97)
	rows := []SparseRow{row(6, 0, 3), row(0, 0, 1, 1, -1)}
	assertSameSolve(t, rows, 2, mod)
}

func TestSolveGraphZeroRowConsistentAndInconsistent(t *testing.T) {
	mod := big.NewInt(97)
	assertSameSolve(t, []SparseRow{{Coeffs: map[int]*big.Int{}, RHS: big.NewInt(0)}}, 1, mod)
	assertSameSolve(t, []SparseRow{{Coeffs: map[int]*big.Int{}, RHS: big.NewInt(5)}}, 1, mod)
}

func TestSolveGraphIsolatedVariable(t *testing.T) {
	mod := big.NewInt(97)
	rows := []SparseRow{row(6, 0, 3), row(0, 0, 1, 1, -1)}
	assertSameSolve(t, rows, 3, mod)
}

func TestSolveGraphCoeffReducesToZero(t *testing.T) {
	mod := big.NewInt(97)
	rows := []SparseRow{{Coeffs: map[int]*big.Int{0: big.NewInt(97), 1: big.NewInt(3)}, RHS: big.NewInt(6)}}
	assertSameSolve(t, rows, 2, mod)
}

func TestSolveGraphDifferentialRandom(t *testing.T) {
	rng := rand.New(rand.NewSource(0xA715A))
	mods := []*big.Int{big.NewInt(101), big.NewInt(7), mustPrime("115792089237316195423570985008687907852837564279074904382605163141518161494337")}
	for _, mod := range mods {
		for iter := 0; iter < 3000; iter++ {
			numVars := 1 + rng.Intn(8)
			numRows := rng.Intn(2*numVars + 3)
			rows := make([]SparseRow, 0, numRows)
			for r := 0; r < numRows; r++ {
				rows = append(rows, randRow(rng, numVars, mod))
			}
			assertSameSolve(t, rows, numVars, mod)
		}
	}
}

func randRow(rng *rand.Rand, numVars int, mod *big.Int) SparseRow {
	coeffs := map[int]*big.Int{}
	kind := rng.Intn(10)
	nnz := 2
	switch {
	case kind < 1:
		nnz = 0
	case kind < 3:
		nnz = 1
	}
	if nnz > numVars {
		nnz = numVars
	}
	perm := rng.Perm(numVars)
	for i := 0; i < nnz; i++ {
		coeffs[perm[i]] = randCoeff(rng, mod)
	}
	return SparseRow{Coeffs: coeffs, RHS: randCoeff(rng, mod)}
}

func randCoeff(rng *rand.Rand, mod *big.Int) *big.Int {
	span := new(big.Int).Mul(mod, big.NewInt(4))
	c := new(big.Int).Rand(rng, span)
	c.Sub(c, new(big.Int).Mul(mod, big.NewInt(2)))
	return c
}

func mustPrime(s string) *big.Int {
	p, ok := new(big.Int).SetString(s, 10)
	if !ok {
		panic("bad prime")
	}
	return p
}
