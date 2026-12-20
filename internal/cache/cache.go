package cache

import (
	"context"
	"sync"
	"time"
)

const missRefreshThrottle = 2 * time.Second

type SourcesLoader func(context.Context) (map[string]bool, error)

type Sources struct {
	load SourcesLoader
	mu   sync.RWMutex
	norm map[string]bool

	missMu   sync.Mutex
	lastMiss time.Time
}

func NewSources(load SourcesLoader) *Sources {
	return &Sources{load: load, norm: map[string]bool{}}
}

func (c *Sources) Refresh(ctx context.Context) error {
	next, err := c.load(ctx)
	if err != nil {
		return err
	}
	if next == nil {
		next = map[string]bool{}
	}
	c.mu.Lock()
	c.norm = next
	c.mu.Unlock()
	return nil
}

func (c *Sources) Normalized(source string) (normalized, ok bool) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	n, ok := c.norm[source]
	return n, ok
}

func (c *Sources) NormalizedOrRefresh(ctx context.Context, source string) (normalized, ok bool) {
	if n, ok := c.Normalized(source); ok {
		return n, true
	}

	c.missMu.Lock()
	defer c.missMu.Unlock()
	if n, ok := c.Normalized(source); ok {
		return n, true
	}
	if time.Since(c.lastMiss) < missRefreshThrottle {
		return false, false
	}
	c.lastMiss = time.Now()
	if err := c.Refresh(ctx); err != nil {
		return false, false
	}
	return c.Normalized(source)
}
