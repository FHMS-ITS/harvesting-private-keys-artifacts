package recover

import (
	"errors"
	"fmt"
	"math/big"
)

var ErrInconsistentSystem = errors.New("recover: inconsistent linear system")

type SparseRow struct {
	Coeffs map[int]*big.Int
	RHS    *big.Int
}

func SolveModLinear(rows []SparseRow, numVars int, modulus *big.Int) ([]*big.Int, []bool, error) {
	if modulus == nil || modulus.Sign() <= 0 {
		return nil, nil, fmt.Errorf("recover: SolveModLinear needs a positive modulus")
	}
	if numVars < 0 {
		return nil, nil, fmt.Errorf("recover: SolveModLinear negative numVars %d", numVars)
	}

	m := make([][]*big.Int, len(rows))
	for i, r := range rows {
		aug := make([]*big.Int, numVars+1)
		for j := range aug {
			aug[j] = big.NewInt(0)
		}
		for v, c := range r.Coeffs {
			if v < 0 || v >= numVars {
				return nil, nil, fmt.Errorf("recover: SolveModLinear var index %d out of range [0,%d)", v, numVars)
			}
			aug[v] = new(big.Int).Mod(c, modulus)
		}
		if r.RHS != nil {
			aug[numVars] = new(big.Int).Mod(r.RHS, modulus)
		}
		m[i] = aug
	}

	isPivot := make([]bool, numVars)
	pivotRowOfCol := make([]int, numVars)
	for c := range pivotRowOfCol {
		pivotRowOfCol[c] = -1
	}

	pivot := 0
	for col := 0; col < numVars && pivot < len(m); col++ {
		sel := -1
		for r := pivot; r < len(m); r++ {
			if m[r][col].Sign() != 0 {
				sel = r
				break
			}
		}
		if sel == -1 {
			continue
		}
		m[pivot], m[sel] = m[sel], m[pivot]

		inv := new(big.Int).ModInverse(m[pivot][col], modulus)
		if inv == nil {
			return nil, nil, fmt.Errorf("recover: SolveModLinear non-invertible pivot at col %d (modulus not prime?)", col)
		}
		for j := col; j <= numVars; j++ {
			m[pivot][j].Mul(m[pivot][j], inv)
			m[pivot][j].Mod(m[pivot][j], modulus)
		}
		for r := 0; r < len(m); r++ {
			if r == pivot || m[r][col].Sign() == 0 {
				continue
			}
			factor := new(big.Int).Set(m[r][col])
			for j := col; j <= numVars; j++ {
				t := new(big.Int).Mul(factor, m[pivot][j])
				m[r][j].Sub(m[r][j], t)
				m[r][j].Mod(m[r][j], modulus)
			}
		}
		isPivot[col] = true
		pivotRowOfCol[col] = pivot
		pivot++
	}

	for r := range m {
		allZero := true
		for j := 0; j < numVars; j++ {
			if m[r][j].Sign() != 0 {
				allZero = false
				break
			}
		}
		if allZero && m[r][numVars].Sign() != 0 {
			return nil, nil, fmt.Errorf("recover: SolveModLinear (row %d: 0 = %s): %w", r, m[r][numVars], ErrInconsistentSystem)
		}
	}

	values := make([]*big.Int, numVars)
	determined := make([]bool, numVars)
	for v := 0; v < numVars; v++ {
		if !isPivot[v] {
			continue
		}
		pr := pivotRowOfCol[v]
		dependsOnFree := false
		for j := 0; j < numVars; j++ {
			if j != v && m[pr][j].Sign() != 0 {
				dependsOnFree = true
				break
			}
		}
		if dependsOnFree {
			continue
		}
		determined[v] = true
		values[v] = new(big.Int).Set(m[pr][numVars])
	}
	return values, determined, nil
}
