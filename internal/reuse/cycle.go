package reuse

import (
	"errors"
	"fmt"
	"log/slog"
	"math/big"
	"time"

	"bn/internal/pgstore"
	"bn/internal/recover"
	v1 "bn/schemas/gen/go/biased_nonces/v1"
)

type CycleStats struct {
	Components          int
	Cyclic              int
	SkippedTooLarge     int
	SkippedInconsistent int
	SignRecovered       int
	Stuck               int
}

func CycleDetect(members []pgstore.ReuseMember, maxComponentNodes int, budget SeedBudget, log *slog.Logger) ([]pgstore.NonceReuseFinding, []pgstore.SharedNonceRecovery, CycleStats, error) {
	var stats CycleStats
	if log == nil {
		return nil, nil, stats, fmt.Errorf("reuse cycle: nil logger")
	}
	if maxComponentNodes <= 0 {
		return nil, nil, stats, fmt.Errorf("reuse cycle: maxComponentNodes must be > 0, got %d", maxComponentNodes)
	}
	if budget.MaxCycleEdges < 4 {
		return nil, nil, stats, fmt.Errorf("reuse cycle: seed budget MaxCycleEdges must be >= 4 (the bipartite girth), got %d", budget.MaxCycleEdges)
	}

	uf := newUnionFind()
	for i := range members {
		uf.union(keyNode(members[i]), nonceNode(members[i]))
	}
	comps := map[string][]int{}
	var compOrder []string
	for i := range members {
		root := uf.find(keyNode(members[i]))
		if _, ok := comps[root]; !ok {
			compOrder = append(compOrder, root)
		}
		comps[root] = append(comps[root], i)
	}

	known := map[string][]byte{}
	recovered := map[string]pgstore.SharedNonceRecovery{}

	for _, root := range compOrder {
		idxs := comps[root]
		nonceSet := map[string]struct{}{}
		keySet := map[string]struct{}{}
		edgeSet := map[string]struct{}{}
		for _, i := range idxs {
			m := members[i]
			nn, kn := nonceNode(m), keyNode(m)
			nonceSet[nn] = struct{}{}
			keySet[kn] = struct{}{}
			edgeSet[kn+"\x00"+nn] = struct{}{}
		}
		nodes := len(nonceSet) + len(keySet)
		stats.Components++
		if nodes > maxComponentNodes {
			log.Warn("reuse cycle: skipping oversized component",
				"nodes", nodes, "keys", len(keySet), "nonces", len(nonceSet))
			stats.SkippedTooLarge++
			continue
		}
		if len(edgeSet) < nodes {
			continue
		}

		nonceVar := make(map[string]int, len(nonceSet))
		for nn := range nonceSet {
			nonceVar[nn] = len(nonceVar)
		}
		keyVar := make(map[string]int, len(keySet))
		for kn := range keySet {
			keyVar[kn] = len(nonceVar) + len(keyVar)
		}
		numVars := len(nonceVar) + len(keyVar)

		mod, err := componentModulus(members[idxs[0]])
		if err != nil {
			return nil, nil, stats, err
		}
		rows := make([]recover.SparseRow, 0, len(idxs))
		for _, i := range idxs {
			m := members[i]
			r, err := edgeRow(m, nonceVar[nonceNode(m)], keyVar[keyNode(m)])
			if err != nil {
				return nil, nil, stats, err
			}
			rows = append(rows, r)
		}
		values, determined, err := recover.SolveGraph(rows, numVars, mod)
		solved := err == nil
		if err != nil && !errors.Is(err, recover.ErrInconsistentSystem) {
			return nil, nil, stats, fmt.Errorf("reuse cycle solve: %w", err)
		}
		if solved {
			for _, i := range idxs {
				m := members[i]
				if _, done := known[string(m.Pubkey)]; done {
					continue
				}
				nv := nonceVar[nonceNode(m)]
				if !determined[nv] {
					continue
				}
				priv, ok, err := recoverWithNonce(m, values[nv])
				if err != nil {
					return nil, nil, stats, err
				}
				if !ok {
					continue
				}
				known[string(m.Pubkey)] = priv
				recovered[string(m.Pubkey)] = pgstore.SharedNonceRecovery{
					Pubkey:  m.Pubkey,
					Source:  m.Source,
					Privkey: priv,
					Cause:   pgstore.CauseSharedNonce,
				}
			}
		}

		signRec := 0
		stuck := false
		if keysRemainUnknown(idxs, members, known) {
			signRec, stuck, err = signRecover(idxs, members, mod, known, recovered, budget, log)
			if err != nil {
				return nil, nil, stats, err
			}
		}
		switch {
		case stuck:
			stats.Stuck++
		case signRec > 0:
			stats.SignRecovered++
		case solved:
			stats.Cyclic++
		default:
			log.Warn("reuse cycle: skipping inconsistent component",
				"nodes", nodes, "keys", len(keySet), "nonces", len(nonceSet))
			stats.SkippedInconsistent++
		}
	}

	groups := map[groupKey][]pgstore.ReuseMember{}
	var order []groupKey
	for _, m := range members {
		gk := groupKey{m.Curve, string(m.R)}
		if _, ok := groups[gk]; !ok {
			order = append(order, gk)
		}
		groups[gk] = append(groups[gk], m)
	}
	var recoveredOrder []groupKey
	for _, gk := range order {
		for _, m := range groups[gk] {
			if _, ok := known[string(m.Pubkey)]; ok {
				recoveredOrder = append(recoveredOrder, gk)
				break
			}
		}
	}
	findings := buildFindings(recoveredOrder, groups, known)
	recoveries := orderRecoveries(members, recovered)
	return findings, recoveries, stats, nil
}

func componentModulus(m pgstore.ReuseMember) (*big.Int, error) {
	switch m.Algo {
	case int16(v1.Algo_ALGO_ECDSA), int16(v1.Algo_ALGO_SCHNORR):
		c, err := weierstrass(m.Curve)
		if err != nil {
			return nil, err
		}
		return c.Order(), nil
	case int16(v1.Algo_ALGO_EDDSA):
		ec, err := edwards(m.Curve)
		if err != nil {
			return nil, err
		}
		return ec.Order(), nil
	default:
		return nil, fmt.Errorf("reuse cycle: unknown algo %d", m.Algo)
	}
}

func edgeRow(m pgstore.ReuseMember, nonceVar, keyVar int) (recover.SparseRow, error) {
	r := new(big.Int).SetBytes(m.R)
	s := new(big.Int).SetBytes(m.S)
	h := new(big.Int).SetBytes(m.MsgHash)
	switch m.Algo {
	case int16(v1.Algo_ALGO_ECDSA):
		return recover.SparseRow{
			Coeffs: map[int]*big.Int{nonceVar: s, keyVar: new(big.Int).Neg(r)},
			RHS:    h,
		}, nil
	case int16(v1.Algo_ALGO_SCHNORR):
		c, err := weierstrass(m.Curve)
		if err != nil {
			return recover.SparseRow{}, err
		}
		pX := new(big.Int).SetBytes(m.Pubkey)
		e := c.Bip340Challenge(r, pX, h)
		return recover.SparseRow{
			Coeffs: map[int]*big.Int{nonceVar: big.NewInt(1), keyVar: e},
			RHS:    s,
		}, nil
	case int16(v1.Algo_ALGO_EDDSA):
		return recover.SparseRow{
			Coeffs: map[int]*big.Int{nonceVar: big.NewInt(1), keyVar: h},
			RHS:    s,
		}, nil
	default:
		return recover.SparseRow{}, fmt.Errorf("reuse cycle: unknown algo %d", m.Algo)
	}
}

func signedEdgeRow(m pgstore.ReuseMember, nonceVar, keyVar, sign int) (recover.SparseRow, error) {
	row, err := edgeRow(m, nonceVar, keyVar)
	if err != nil {
		return recover.SparseRow{}, err
	}
	if sign < 0 {
		row.Coeffs[nonceVar] = new(big.Int).Neg(row.Coeffs[nonceVar])
	}
	return row, nil
}

type SeedBudget struct {
	MaxCycleEdges int
	MaxCycles     int64
	MaxSolves     int64
	Deadline      time.Time
}

const InlineDeadline = 250 * time.Millisecond

var InlineSeedBudget = SeedBudget{MaxCycleEdges: 10, MaxCycles: 1 << 12, MaxSolves: 1 << 13}

type seedBudgetTracker struct {
	solves    int64
	steps     int64
	maxSolves int64
	deadline  time.Time
	hit       bool
}

func (t *seedBudgetTracker) overBudget() bool {
	if t == nil || t.hit {
		return t != nil && t.hit
	}
	if t.maxSolves > 0 && t.solves >= t.maxSolves {
		t.hit = true
		return true
	}
	t.steps++
	if !t.deadline.IsZero() && t.steps&4095 == 0 && time.Now().After(t.deadline) {
		t.hit = true
		return true
	}
	return false
}

const maxBootstrapRounds = 4096

func signRecover(idxs []int, members []pgstore.ReuseMember, mod *big.Int, known map[string][]byte, recovered map[string]pgstore.SharedNonceRecovery, budget SeedBudget, log *slog.Logger) (int, bool, error) {
	order, groups := componentGroups(idxs, members)
	before := countKnownIn(idxs, members, known)
	var cyclesTried int64
	tracker := &seedBudgetTracker{maxSolves: budget.MaxSolves, deadline: budget.Deadline}

	recoveredHere := func() int { return countKnownIn(idxs, members, known) - before }

	for round := 0; round < maxBootstrapRounds; round++ {
		for {
			progress, err := recoverPass(order, groups, known, recovered)
			if err != nil {
				return 0, false, err
			}
			if !progress {
				break
			}
		}
		if !keysRemainUnknown(idxs, members, known) {
			return recoveredHere(), false, nil
		}

		unknown := pubkeySet(known)
		var seeded bool
		var seedErr error
		enumerateSimpleCycles(idxs, members, unknown, budget.MaxCycleEdges, tracker, func(cycle []int) bool {
			cyclesTried++
			if budget.MaxCycles > 0 && cyclesTried > budget.MaxCycles {
				tracker.hit = true
				return true
			}
			rec, err := tryCycleSigns(cycle, members, mod, known, recovered, tracker)
			if err != nil {
				seedErr = err
				return true
			}
			if tracker.hit {
				return true
			}
			if rec > 0 {
				seeded = true
				return true
			}
			return false
		})
		if seedErr != nil {
			return 0, false, seedErr
		}
		if seeded {
			continue
		}
		if tracker.hit {
			log.Warn("reuse cycle: sign search hit the resource budget with unrecovered keys — STUCK, left for the background solver",
				"cyclesTried", cyclesTried, "solves", tracker.solves, "maxCycleEdges", budget.MaxCycleEdges)
			return recoveredHere(), true, nil
		}
		cyclic := hasCycleAmongUnknown(idxs, members, unknown)
		if cyclic && unknownSubgraphNodes(idxs, members, unknown) > budget.MaxCycleEdges {
			log.Warn("reuse cycle: no seed cycle within the length budget for a cyclic unrecovered sub-component whose cycles may exceed it — STUCK, left for the background solver",
				"maxCycleEdges", budget.MaxCycleEdges)
			return recoveredHere(), true, nil
		}
		return recoveredHere(), false, nil
	}
	return recoveredHere(), keysRemainUnknown(idxs, members, known), nil
}

func keysRemainUnknown(idxs []int, members []pgstore.ReuseMember, known map[string][]byte) bool {
	for _, i := range idxs {
		if _, ok := known[string(members[i].Pubkey)]; !ok {
			return true
		}
	}
	return false
}

func unknownSubgraphNodes(idxs []int, members []pgstore.ReuseMember, knownKeys map[string]bool) int {
	nodes := map[string]struct{}{}
	for _, i := range idxs {
		m := members[i]
		if knownKeys[string(m.Pubkey)] {
			continue
		}
		nodes[keyNode(m)] = struct{}{}
		nodes[nonceNode(m)] = struct{}{}
	}
	return len(nodes)
}

func tryCycleSigns(cycle []int, members []pgstore.ReuseMember, mod *big.Int, known map[string][]byte, recovered map[string]pgstore.SharedNonceRecovery, t *seedBudgetTracker) (int, error) {
	nonceVar := map[string]int{}
	for _, i := range cycle {
		nn := nonceNode(members[i])
		if _, ok := nonceVar[nn]; !ok {
			nonceVar[nn] = len(nonceVar)
		}
	}
	keyVar := map[string]int{}
	for _, i := range cycle {
		kn := keyNode(members[i])
		if _, ok := keyVar[kn]; !ok {
			keyVar[kn] = len(nonceVar) + len(keyVar)
		}
	}
	numVars := len(nonceVar) + len(keyVar)

	E := len(cycle)
	for combo := 0; combo < (1 << (E - 1)); combo++ {
		if t.overBudget() {
			return 0, nil
		}
		rows := make([]recover.SparseRow, 0, E)
		for j, i := range cycle {
			sign := 1
			if j > 0 && combo&(1<<(j-1)) != 0 {
				sign = -1
			}
			m := members[i]
			row, err := signedEdgeRow(m, nonceVar[nonceNode(m)], keyVar[keyNode(m)], sign)
			if err != nil {
				return 0, err
			}
			rows = append(rows, row)
		}
		t.solves++
		values, determined, err := recover.SolveModLinear(rows, numVars, mod)
		if err != nil {
			if errors.Is(err, recover.ErrInconsistentSystem) {
				continue
			}
			return 0, fmt.Errorf("reuse cycle bootstrap solve: %w", err)
		}
		n := 0
		for _, i := range cycle {
			m := members[i]
			if _, done := known[string(m.Pubkey)]; done {
				continue
			}
			nv := nonceVar[nonceNode(m)]
			if !determined[nv] {
				continue
			}
			priv, ok, err := recoverWithNonce(m, values[nv])
			if err != nil {
				return 0, err
			}
			if !ok {
				continue
			}
			known[string(m.Pubkey)] = priv
			recovered[string(m.Pubkey)] = pgstore.SharedNonceRecovery{
				Pubkey:  m.Pubkey,
				Source:  m.Source,
				Privkey: priv,
				Cause:   pgstore.CauseSharedNonce,
			}
			n++
		}
		if n > 0 {
			return n, nil
		}
	}
	return 0, nil
}

func componentGroups(idxs []int, members []pgstore.ReuseMember) ([]groupKey, map[groupKey][]pgstore.ReuseMember) {
	groups := map[groupKey][]pgstore.ReuseMember{}
	var order []groupKey
	for _, i := range idxs {
		m := members[i]
		gk := groupKey{m.Curve, string(m.R)}
		if _, ok := groups[gk]; !ok {
			order = append(order, gk)
		}
		groups[gk] = append(groups[gk], m)
	}
	return order, groups
}

func countKnownIn(idxs []int, members []pgstore.ReuseMember, known map[string][]byte) int {
	seen := map[string]bool{}
	n := 0
	for _, i := range idxs {
		p := string(members[i].Pubkey)
		if seen[p] {
			continue
		}
		seen[p] = true
		if _, ok := known[p]; ok {
			n++
		}
	}
	return n
}

func pubkeySet(known map[string][]byte) map[string]bool {
	s := make(map[string]bool, len(known))
	for p := range known {
		s[p] = true
	}
	return s
}

func keyNode(m pgstore.ReuseMember) string { return "K" + string(m.Pubkey) }

func nonceNode(m pgstore.ReuseMember) string {
	b := make([]byte, 0, 5+len(m.R))
	b = append(b, 'N', byte(m.Curve>>8), byte(m.Curve), byte(m.Algo>>8), byte(m.Algo))
	b = append(b, m.R...)
	return string(b)
}

type unionFind struct{ parent map[string]string }

func newUnionFind() *unionFind { return &unionFind{parent: map[string]string{}} }

func (u *unionFind) find(x string) string {
	if _, ok := u.parent[x]; !ok {
		u.parent[x] = x
	}
	root := x
	for u.parent[root] != root {
		root = u.parent[root]
	}
	for u.parent[x] != root {
		u.parent[x], x = root, u.parent[x]
	}
	return root
}

func (u *unionFind) union(a, b string) {
	ra, rb := u.find(a), u.find(b)
	if ra != rb {
		u.parent[ra] = rb
	}
}
