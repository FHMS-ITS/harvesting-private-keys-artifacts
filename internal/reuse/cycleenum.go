package reuse

import (
	"sort"

	"bn/internal/pgstore"
)

func enumerateSimpleCycles(idxs []int, members []pgstore.ReuseMember, knownKeys map[string]bool, maxLen int, t *seedBudgetTracker, visit func(cycle []int) bool) bool {
	adj := map[string][]graphEdge{}
	seen := map[string]bool{}
	for _, i := range idxs {
		m := members[i]
		if knownKeys[string(m.Pubkey)] {
			continue
		}
		kn, nn := keyNode(m), nonceNode(m)
		ek := kn + "\x00" + nn
		if seen[ek] {
			continue
		}
		seen[ek] = true
		adj[kn] = append(adj[kn], graphEdge{to: nn, idx: i, ekey: ek})
		adj[nn] = append(adj[nn], graphEdge{to: kn, idx: i, ekey: ek})
	}
	nodes := make([]string, 0, len(adj))
	for nd := range adj {
		nodes = append(nodes, nd)
		es := adj[nd]
		sort.Slice(es, func(a, b int) bool { return es[a].to < es[b].to })
	}
	sort.Strings(nodes)

	path := make([]int, 0, maxLen)
	onPath := map[string]bool{}

	var dfs func(u, s, firstNode string, depth, target int) bool
	dfs = func(u, s, firstNode string, depth, target int) bool {
		if t.overBudget() {
			return true
		}
		for _, e := range adj[u] {
			w := e.to
			if w == s {
				if depth == target-1 && firstNode < u {
					cyc := append(append([]int(nil), path...), e.idx)
					if visit(cyc) {
						return true
					}
				}
				continue
			}
			if depth >= target-1 {
				continue
			}
			if w < s || onPath[w] {
				continue
			}
			onPath[w] = true
			path = append(path, e.idx)
			if dfs(w, s, firstNode, depth+1, target) {
				return true
			}
			path = path[:len(path)-1]
			onPath[w] = false
		}
		return false
	}

	for target := 4; target <= maxLen; target += 2 {
		for _, s := range nodes {
			onPath[s] = true
			for _, e := range adj[s] {
				w := e.to
				if w <= s {
					continue
				}
				onPath[w] = true
				path = append(path, e.idx)
				if dfs(w, s, w, 1, target) {
					return true
				}
				path = path[:len(path)-1]
				onPath[w] = false
			}
			onPath[s] = false
		}
	}
	return false
}
