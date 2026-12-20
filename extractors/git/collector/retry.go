package main

import (
	"context"
	"time"
)

func defaultBackoff(attempt int) time.Duration {
	const (
		base = 100 * time.Millisecond
		ceil = 30 * time.Second
	)
	if attempt < 0 {
		attempt = 0
	}
	d := base << uint(attempt)
	if d <= 0 || d > ceil {
		return ceil
	}
	return d
}

func sleepCtx(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-t.C:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}
