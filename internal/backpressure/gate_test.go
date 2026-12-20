package backpressure

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"testing"
	"time"
)

func discardGateLog() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}

func scriptedGate(t *testing.T, high, low int, poll time.Duration, depths []int) (*QueueGate, *gateCounters) {
	t.Helper()
	c := &gateCounters{clock: time.Unix(0, 0)}
	g := &QueueGate{
		high: high,
		low:  low,
		poll: poll,
		log:  discardGateLog(),
		now:  func() time.Time { return c.clock },
		inspect: func() (int, error) {
			if c.inspectCalls >= len(depths) {
				t.Fatalf("inspect called %d times, script only has %d", c.inspectCalls+1, len(depths))
			}
			d := depths[c.inspectCalls]
			c.inspectCalls++
			return d, nil
		},
		sleep: func(ctx context.Context, d time.Duration) error {
			if err := ctx.Err(); err != nil {
				return err
			}
			c.sleepCalls++
			c.clock = c.clock.Add(d)
			return nil
		},
	}
	return g, c
}

type gateCounters struct {
	inspectCalls int
	sleepCalls   int
	clock        time.Time
}

func TestQueueGateNilIsDisabled(t *testing.T) {
	var g *QueueGate
	if err := g.Wait(context.Background()); err != nil {
		t.Fatalf("nil gate Wait: %v", err)
	}
}

func TestQueueGateBelowHighProceeds(t *testing.T) {
	g, c := scriptedGate(t, 100, 20, time.Second, []int{5})
	if err := g.Wait(context.Background()); err != nil {
		t.Fatalf("Wait: %v", err)
	}
	if c.inspectCalls != 1 || c.sleepCalls != 0 {
		t.Fatalf("inspect=%d sleep=%d, want 1/0", c.inspectCalls, c.sleepCalls)
	}
}

func TestQueueGateThrottlesInspectWithinPoll(t *testing.T) {
	g, c := scriptedGate(t, 100, 20, 10*time.Second, []int{5, 7})
	ctx := context.Background()

	for i := 0; i < 3; i++ {
		if err := g.Wait(ctx); err != nil {
			t.Fatalf("Wait #%d: %v", i, err)
		}
		c.clock = c.clock.Add(time.Second)
	}
	if c.inspectCalls != 1 {
		t.Fatalf("inspect=%d after three sub-poll Waits, want 1", c.inspectCalls)
	}

	c.clock = c.clock.Add(10 * time.Second)
	if err := g.Wait(ctx); err != nil {
		t.Fatalf("Wait after poll: %v", err)
	}
	if c.inspectCalls != 2 {
		t.Fatalf("inspect=%d after poll elapsed, want 2", c.inspectCalls)
	}
}

func TestQueueGateFloodsThenDrains(t *testing.T) {
	g, c := scriptedGate(t, 100, 20, time.Second, []int{150, 80, 10})
	if err := g.Wait(context.Background()); err != nil {
		t.Fatalf("Wait: %v", err)
	}
	if c.inspectCalls != 3 {
		t.Fatalf("inspect=%d, want 3 (flood + above-low + drained)", c.inspectCalls)
	}
	if c.sleepCalls != 2 {
		t.Fatalf("sleep=%d, want 2 (one per re-probe while blocked)", c.sleepCalls)
	}
}

func TestQueueGateHighWaterInclusive(t *testing.T) {
	g, c := scriptedGate(t, 100, 20, time.Second, []int{100, 20})
	if err := g.Wait(context.Background()); err != nil {
		t.Fatalf("Wait: %v", err)
	}
	if c.sleepCalls != 1 {
		t.Fatalf("sleep=%d, want 1 (depth==high must block once)", c.sleepCalls)
	}
}

func TestQueueGateContextCancelDuringPause(t *testing.T) {
	g, _ := scriptedGate(t, 100, 20, time.Second, []int{150, 150, 150, 150})
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := g.Wait(ctx); !errors.Is(err, context.Canceled) {
		t.Fatalf("Wait on cancelled ctx: got %v, want context.Canceled", err)
	}
}

func TestQueueGateInspectErrorPropagates(t *testing.T) {
	sentinel := errors.New("broker down")
	g := &QueueGate{
		high: 100, low: 20, poll: time.Second, log: discardGateLog(),
		now:     func() time.Time { return time.Unix(0, 0) },
		inspect: func() (int, error) { return 0, sentinel },
		sleep:   func(context.Context, time.Duration) error { return nil },
	}
	err := g.Wait(context.Background())
	if !errors.Is(err, sentinel) {
		t.Fatalf("Wait: got %v, want wrapped %v", err, sentinel)
	}
}

func TestNewQueueGateValidation(t *testing.T) {
	inspect := func() (int, error) { return 0, nil }
	log := discardGateLog()
	cases := map[string]struct {
		high, low int
		poll      time.Duration
	}{
		"high zero":       {0, 0, time.Second},
		"high negative":   {-1, 0, time.Second},
		"low negative":    {100, -1, time.Second},
		"low equals high": {100, 100, time.Second},
		"low above high":  {100, 200, time.Second},
		"poll zero":       {100, 20, 0},
		"poll negative":   {100, 20, -time.Second},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := NewQueueGate(inspect, tc.high, tc.low, tc.poll, log); err == nil {
				t.Fatalf("NewQueueGate(%d,%d,%v): expected error", tc.high, tc.low, tc.poll)
			}
		})
	}

	g, err := NewQueueGate(inspect, 100, 20, time.Second, log)
	if err != nil {
		t.Fatalf("NewQueueGate valid: %v", err)
	}
	if g == nil {
		t.Fatal("NewQueueGate valid returned nil gate")
	}
}
