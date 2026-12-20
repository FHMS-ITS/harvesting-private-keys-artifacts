package pgstore

import (
	"fmt"
)

type SmallNonceProbeFunc func(curve int16, r []byte) bool

type SmallNonceConfirmFunc func(curve int16, r []byte) (k uint64, found bool, err error)

type SmallNonceGateFunc func(curve int16) bool

func (s *Store) UseSmallNonceGate(fn SmallNonceGateFunc) { s.smallNonceGate = fn }

func (s *Store) UseSmallNonceBloom(probe SmallNonceProbeFunc, confirm SmallNonceConfirmFunc) {
	s.probeSmallNonce = probe
	s.confirmSmallNonce = confirm
}

type smallNonceFinding struct {
	r []byte
	k int64
}

type smallNonceHitKey struct {
	curve int16
	r     string
}

func (s *Store) resolveBloomSmallNonce(curve int16, rs [][]byte) ([]smallNonceFinding, error) {
	if s.probeSmallNonce == nil {
		return nil, nil
	}
	seen := make(map[string]struct{}, len(rs))
	var out []smallNonceFinding
	for _, r := range rs {
		rk := string(r)
		if _, dup := seen[rk]; dup {
			continue
		}
		seen[rk] = struct{}{}
		if !s.probeSmallNonce(curve, r) {
			continue
		}
		if s.confirmSmallNonce == nil {
			return nil, fmt.Errorf("small-nonce: curve %d r=%x hit the Bloom but no confirm function is configured", curve, r)
		}
		key := smallNonceHitKey{curve: curve, r: rk}
		if v, ok := s.smallNonceHits.Load(key); ok {
			out = append(out, smallNonceFinding{r: r, k: v.(int64)})
			continue
		}
		k, found, err := s.confirmSmallNonce(curve, r)
		if err != nil {
			return nil, fmt.Errorf("small-nonce confirm (curve %d r=%x): %w", curve, r, err)
		}
		if !found {
			continue
		}
		s.smallNonceHits.Store(key, int64(k))
		out = append(out, smallNonceFinding{r: r, k: int64(k)})
	}
	return out, nil
}
