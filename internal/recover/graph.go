package recover

import (
	"fmt"
	"math/big"
)

func SolveGraph(rows []SparseRow, numVars int, modulus *big.Int) ([]*big.Int, []bool, error) {
	if modulus == nil || modulus.Sign() <= 0 {
		return nil, nil, fmt.Errorf("recover: SolveGraph needs a positive modulus")
	}
	if numVars < 0 {
		return nil, nil, fmt.Errorf("recover: SolveGraph negative numVars %d", numVars)
	}

	type edge struct {
		u, v int
		a, b *big.Int
		c    *big.Int
	}
	type unary struct {
		u    int
		a, c *big.Int
	}
	var edges []edge
	var unaries []unary
	adj := make([][]int, numVars)

	reduce := func(x *big.Int) *big.Int {
		if x == nil {
			return big.NewInt(0)
		}
		return new(big.Int).Mod(x, modulus)
	}
	inv := func(x *big.Int) (*big.Int, error) {
		z := new(big.Int).ModInverse(x, modulus)
		if z == nil {
			return nil, fmt.Errorf("recover: SolveGraph non-invertible coefficient %s (modulus not prime?)", x)
		}
		return z, nil
	}

	for _, r := range rows {
		var vs []int
		var cs []*big.Int
		for v, c := range r.Coeffs {
			if v < 0 || v >= numVars {
				return nil, nil, fmt.Errorf("recover: SolveGraph var index %d out of range [0,%d)", v, numVars)
			}
			rc := reduce(c)
			if rc.Sign() != 0 {
				vs = append(vs, v)
				cs = append(cs, rc)
			}
		}
		rhs := reduce(r.RHS)
		switch len(vs) {
		case 0:
			if rhs.Sign() != 0 {
				return nil, nil, fmt.Errorf("recover: SolveGraph (0 = %s): %w", rhs, ErrInconsistentSystem)
			}
		case 1:
			unaries = append(unaries, unary{u: vs[0], a: cs[0], c: rhs})
		case 2:
			ei := len(edges)
			edges = append(edges, edge{u: vs[0], v: vs[1], a: cs[0], b: cs[1], c: rhs})
			adj[vs[0]] = append(adj[vs[0]], ei)
			adj[vs[1]] = append(adj[vs[1]], ei)
		default:
			return nil, nil, fmt.Errorf("recover: SolveGraph row has %d nonzero coefficients, want <=2", len(vs))
		}
	}

	coef := make([]*big.Int, numVars)
	cons := make([]*big.Int, numVars)
	comp := make([]int, numVars)
	edgeUsed := make([]bool, len(edges))
	for i := range comp {
		comp[i] = -1
	}
	var compVars [][]int

	for start := 0; start < numVars; start++ {
		if comp[start] != -1 {
			continue
		}
		cid := len(compVars)
		compVars = append(compVars, []int{start})
		coef[start] = big.NewInt(1)
		cons[start] = big.NewInt(0)
		comp[start] = cid
		queue := []int{start}
		for len(queue) > 0 {
			u := queue[0]
			queue = queue[1:]
			for _, ei := range adj[u] {
				e := edges[ei]
				var w int
				var au, aw *big.Int
				if e.u == u {
					w, au, aw = e.v, e.a, e.b
				} else {
					w, au, aw = e.u, e.b, e.a
				}
				if comp[w] != -1 {
					continue
				}
				awInv, err := inv(aw)
				if err != nil {
					return nil, nil, err
				}
				cw := new(big.Int).Mul(au, coef[u])
				cw.Neg(cw)
				cw.Mul(cw, awInv)
				cw.Mod(cw, modulus)
				kw := new(big.Int).Mul(au, cons[u])
				kw.Sub(e.c, kw)
				kw.Mul(kw, awInv)
				kw.Mod(kw, modulus)
				coef[w] = cw
				cons[w] = kw
				comp[w] = cid
				edgeUsed[ei] = true
				compVars[cid] = append(compVars[cid], w)
				queue = append(queue, w)
			}
		}
	}

	type constraint struct{ A, C *big.Int }
	compCons := make([][]constraint, len(compVars))
	for ei := range edges {
		if edgeUsed[ei] {
			continue
		}
		e := edges[ei]
		A := new(big.Int).Mul(e.a, coef[e.u])
		tmp := new(big.Int).Mul(e.b, coef[e.v])
		A.Add(A, tmp)
		A.Mod(A, modulus)
		C := new(big.Int).Mul(e.a, cons[e.u])
		tmp2 := new(big.Int).Mul(e.b, cons[e.v])
		C.Add(C, tmp2)
		C.Sub(e.c, C)
		C.Mod(C, modulus)
		compCons[comp[e.u]] = append(compCons[comp[e.u]], constraint{A, C})
	}
	for _, un := range unaries {
		A := new(big.Int).Mul(un.a, coef[un.u])
		A.Mod(A, modulus)
		C := new(big.Int).Mul(un.a, cons[un.u])
		C.Sub(un.c, C)
		C.Mod(C, modulus)
		compCons[comp[un.u]] = append(compCons[comp[un.u]], constraint{A, C})
	}

	values := make([]*big.Int, numVars)
	determined := make([]bool, numVars)
	for cid := 0; cid < len(compVars); cid++ {
		var t0 *big.Int
		for _, con := range compCons[cid] {
			if con.A.Sign() != 0 {
				aInv, err := inv(con.A)
				if err != nil {
					return nil, nil, err
				}
				t0 = new(big.Int).Mul(con.C, aInv)
				t0.Mod(t0, modulus)
				break
			}
		}
		if t0 == nil {
			for _, con := range compCons[cid] {
				if con.C.Sign() != 0 {
					return nil, nil, fmt.Errorf("recover: SolveGraph (0 = %s): %w", con.C, ErrInconsistentSystem)
				}
			}
			continue
		}
		for _, con := range compCons[cid] {
			lhs := new(big.Int).Mul(con.A, t0)
			lhs.Mod(lhs, modulus)
			if lhs.Cmp(con.C) != 0 {
				return nil, nil, fmt.Errorf("recover: SolveGraph (%s != %s): %w", lhs, con.C, ErrInconsistentSystem)
			}
		}
		for _, v := range compVars[cid] {
			val := new(big.Int).Mul(coef[v], t0)
			val.Add(val, cons[v])
			val.Mod(val, modulus)
			values[v] = val
			determined[v] = true
		}
	}
	return values, determined, nil
}
