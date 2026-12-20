package backpressure

import (
	"context"
	"fmt"
	"log/slog"
	"sync"
	"time"
)

type QueueGate struct {
	mu sync.Mutex

	inspect   func() (int, error)
	high, low int
	poll      time.Duration
	log       *slog.Logger

	now   func() time.Time
	sleep func(context.Context, time.Duration) error

	lastCheck time.Time
	lastDepth int
	checked   bool
}

func NewQueueGate(inspect func() (int, error), high, low int, poll time.Duration, log *slog.Logger) (*QueueGate, error) {
	if high <= 0 {
		return nil, fmt.Errorf("high-water mark must be > 0, got %d", high)
	}
	if low < 0 {
		return nil, fmt.Errorf("low-water mark must be >= 0, got %d", low)
	}
	if low >= high {
		return nil, fmt.Errorf("low-water mark %d must be below high-water mark %d", low, high)
	}
	if poll <= 0 {
		return nil, fmt.Errorf("poll interval must be > 0, got %v", poll)
	}
	return &QueueGate{
		inspect: inspect,
		high:    high,
		low:     low,
		poll:    poll,
		log:     log,
		now:     time.Now,
		sleep:   sleepCtx,
	}, nil
}

func (g *QueueGate) Wait(ctx context.Context) error {
	if g == nil {
		return nil
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.checked && g.lastDepth < g.high && g.now().Sub(g.lastCheck) < g.poll {
		return nil
	}
	depth, err := g.refresh()
	if err != nil {
		return err
	}
	if depth < g.high {
		return nil
	}
	g.log.Warn("backpressure: producer paused, queue flooded",
		"depth", depth, "high", g.high, "low", g.low)
	for depth > g.low {
		if err := g.sleep(ctx, g.poll); err != nil {
			return err
		}
		if depth, err = g.refresh(); err != nil {
			return err
		}
	}
	g.log.Info("backpressure: producer resumed, queue drained", "depth", depth, "low", g.low)
	return nil
}

func (g *QueueGate) refresh() (int, error) {
	d, err := g.inspect()
	if err != nil {
		return 0, fmt.Errorf("inspect queue depth: %w", err)
	}
	g.lastDepth, g.lastCheck, g.checked = d, g.now(), true
	return d, nil
}

func sleepCtx(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}
