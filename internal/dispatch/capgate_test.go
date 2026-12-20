package dispatch

import (
	"errors"
	"testing"
	"time"
)

func TestCapGateBlocksOverMaxReadyAndCachesWithinTTL(t *testing.T) {
	var (
		ready  int
		calls  int
		clockT = time.Unix(1000, 0)
	)
	g, err := NewCapGate(func(string) (int, error) { calls++; return ready, nil }, 100, 250*time.Millisecond)
	if err != nil {
		t.Fatalf("NewCapGate: %v", err)
	}
	g.now = func() time.Time { return clockT }

	ready = 50
	if ok, err := g.Allow("s0"); err != nil || !ok {
		t.Fatalf("Allow under cap = %v,%v; want true,nil", ok, err)
	}
	if calls != 1 {
		t.Fatalf("probe calls = %d, want 1", calls)
	}

	ready = 500
	if ok, _ := g.Allow("s0"); !ok {
		t.Fatalf("Allow within TTL must serve the cached under-cap reading; got blocked")
	}
	if calls != 1 {
		t.Fatalf("probe calls within TTL = %d, want 1 (cached)", calls)
	}

	clockT = clockT.Add(300 * time.Millisecond)
	if ok, _ := g.Allow("s0"); ok {
		t.Fatalf("Allow after TTL with ready=500 > max=100 = true; want blocked")
	}
	if calls != 2 {
		t.Fatalf("probe calls after TTL = %d, want 2 (refreshed)", calls)
	}

	ready = 100
	clockT = clockT.Add(300 * time.Millisecond)
	if ok, _ := g.Allow("s0"); !ok {
		t.Fatalf("Allow at ready==maxReady must be allowed (<=)")
	}
}

func TestCapGatePerShardCache(t *testing.T) {
	depths := map[string]int{"attack.scheduled.0": 10, "attack.scheduled.1": 999}
	g, err := NewCapGate(func(shard string) (int, error) { return depths[shard], nil }, 100, time.Second)
	if err != nil {
		t.Fatalf("NewCapGate: %v", err)
	}
	if ok, _ := g.Allow("attack.scheduled.0"); !ok {
		t.Fatalf("shard 0 (ready 10) should be allowed")
	}
	if ok, _ := g.Allow("attack.scheduled.1"); ok {
		t.Fatalf("shard 1 (ready 999) should be blocked")
	}
}

func TestCapGateProbeErrorFailsLoud(t *testing.T) {
	sentinel := errors.New("broker down")
	g, err := NewCapGate(func(string) (int, error) { return 0, sentinel }, 100, time.Second)
	if err != nil {
		t.Fatalf("NewCapGate: %v", err)
	}
	ok, err := g.Allow("s0")
	if ok {
		t.Fatalf("Allow on probe error = true; want false")
	}
	if !errors.Is(err, sentinel) {
		t.Fatalf("Allow probe error = %v; want wraps the sentinel", err)
	}
}

func TestNewCapGateValidates(t *testing.T) {
	probe := func(string) (int, error) { return 0, nil }
	if _, err := NewCapGate(nil, 100, time.Second); err == nil {
		t.Fatal("nil probe must be a boundary error")
	}
	if _, err := NewCapGate(probe, 0, time.Second); err == nil {
		t.Fatal("maxReady < 1 must be a boundary error")
	}
	if _, err := NewCapGate(probe, 100, 0); err == nil {
		t.Fatal("ttl <= 0 must be a boundary error")
	}
}
