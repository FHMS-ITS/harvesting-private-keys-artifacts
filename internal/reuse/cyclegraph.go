package reuse

import (
	"bn/internal/pgstore"
)

type graphEdge struct {
	to   string
	idx  int
	ekey string
}

func hasCycleAmongUnknown(idxs []int, members []pgstore.ReuseMember, knownKeys map[string]bool) bool {
	uf := newUnionFind()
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
		if uf.find(kn) == uf.find(nn) {
			return true
		}
		uf.union(kn, nn)
	}
	return false
}
