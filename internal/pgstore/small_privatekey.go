package pgstore

import (
	"fmt"

	v1 "bn/schemas/gen/go/biased_nonces/v1"
)

type PubkeyProbeKeyFunc func(curve v1.Curve, algo v1.Algo, pubkey []byte) ([]byte, error)

type SmallPrivatekeyRecoverFunc func(curve v1.Curve, algo v1.Algo, pubkey []byte, k uint64) (priv []byte, ok bool, err error)

func (s *Store) UseSmallPrivatekey(extract PubkeyProbeKeyFunc, recover SmallPrivatekeyRecoverFunc) {
	s.pubkeyProbeKey = extract
	s.recoverSmallPrivatekey = recover
}

type smallPrivatekeyFinding struct {
	priv []byte
	k    uint64
}

type smallPrivatekeyHitKey struct {
	curve int16
	pub   string
}

type smallPrivatekeyCacheEntry struct {
	finding *smallPrivatekeyFinding
}

func (s *Store) resolveSmallPrivatekey(curve v1.Curve, algo v1.Algo, pubkey []byte) (*smallPrivatekeyFinding, error) {
	if s.pubkeyProbeKey == nil || s.recoverSmallPrivatekey == nil {
		return nil, nil
	}
	probeKey, err := s.pubkeyProbeKey(curve, algo, pubkey)
	if err != nil {
		return nil, fmt.Errorf("small-privatekey probe key (curve %d algo %d pubkey %x): %w", curve, algo, pubkey, err)
	}
	if s.probeSmallNonce == nil || !s.probeSmallNonce(int16(curve), probeKey) {
		return nil, nil
	}
	key := smallPrivatekeyHitKey{curve: int16(curve), pub: string(pubkey)}
	if v, ok := s.smallPrivatekeyHits.Load(key); ok {
		return v.(smallPrivatekeyCacheEntry).finding, nil
	}
	if s.confirmSmallNonce == nil {
		return nil, fmt.Errorf("small-privatekey: curve %d pubkey %x hit the Bloom but no confirm function is configured", curve, pubkey)
	}
	k, found, err := s.confirmSmallNonce(int16(curve), probeKey)
	if err != nil {
		return nil, fmt.Errorf("small-privatekey confirm (curve %d pubkey %x): %w", curve, pubkey, err)
	}
	if !found {
		s.smallPrivatekeyHits.Store(key, smallPrivatekeyCacheEntry{finding: nil})
		return nil, nil
	}
	priv, ok, err := s.recoverSmallPrivatekey(curve, algo, pubkey, k)
	if err != nil {
		return nil, fmt.Errorf("small-privatekey recover (curve %d pubkey %x k=%d): %w", curve, pubkey, k, err)
	}
	if !ok {
		return nil, fmt.Errorf("small-privatekey: confirmed scalar %d does not recover pubkey %x (curve %d) — engine inconsistency or non-canonical pubkey encoding", k, pubkey, curve)
	}
	finding := &smallPrivatekeyFinding{priv: priv, k: k}
	s.smallPrivatekeyHits.Store(key, smallPrivatekeyCacheEntry{finding: finding})
	return finding, nil
}
