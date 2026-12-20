package dispatch

import (
	"fmt"
	"time"
)

type CapGate struct {
	probe    func(shard string) (int, error)
	maxReady int
	ttl      time.Duration
	now      func() time.Time
	seen     map[string]gateEntry
}

type gateEntry struct {
	ready int
	at    time.Time
}

func NewCapGate(probe func(shard string) (int, error), maxReady int, ttl time.Duration) (*CapGate, error) {
	switch {
	case probe == nil:
		return nil, fmt.Errorf("cap gate: probe is required")
	case maxReady < 1:
		return nil, fmt.Errorf("cap gate: maxReady must be >= 1, got %d", maxReady)
	case ttl <= 0:
		return nil, fmt.Errorf("cap gate: ttl must be > 0, got %s", ttl)
	}
	return &CapGate{probe: probe, maxReady: maxReady, ttl: ttl, now: time.Now, seen: map[string]gateEntry{}}, nil
}

func (g *CapGate) Allow(shard string) (bool, error) {
	e, ok := g.seen[shard]
	if !ok || g.now().Sub(e.at) >= g.ttl {
		ready, err := g.probe(shard)
		if err != nil {
			return false, fmt.Errorf("cap gate depth probe (shard %q): %w", shard, err)
		}
		e = gateEntry{ready: ready, at: g.now()}
		g.seen[shard] = e
	}
	return e.ready <= g.maxReady, nil
}
