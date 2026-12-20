package backfill

import (
	"context"
	"fmt"
	"time"
)

type pacer struct {
	ticker *time.Ticker
}

func newPacer(ratePerSec float64) (*pacer, error) {
	if ratePerSec < 0 {
		return nil, fmt.Errorf("rate must be >= 0, got %v", ratePerSec)
	}
	if ratePerSec == 0 {
		return &pacer{}, nil
	}
	interval := time.Duration(float64(time.Second) / ratePerSec)
	if interval <= 0 {
		return nil, fmt.Errorf("rate %v yields an unusable tick interval %v", ratePerSec, interval)
	}
	return &pacer{ticker: time.NewTicker(interval)}, nil
}

func (p *pacer) Wait(ctx context.Context) error {
	if p.ticker == nil {
		return nil
	}
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-p.ticker.C:
		return nil
	}
}

func (p *pacer) Stop() {
	if p.ticker != nil {
		p.ticker.Stop()
	}
}
