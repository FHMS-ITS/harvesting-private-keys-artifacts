package backfill

import (
	"context"
	"testing"
	"time"
)

func TestPacerZeroRateIsUnlimited(t *testing.T) {
	p, err := newPacer(0)
	if err != nil {
		t.Fatalf("newPacer(0): %v", err)
	}
	defer p.Stop()

	start := time.Now()
	for i := 0; i < 1000; i++ {
		if err := p.Wait(context.Background()); err != nil {
			t.Fatalf("Wait #%d: %v", i, err)
		}
	}
	if elapsed := time.Since(start); elapsed > 50*time.Millisecond {
		t.Fatalf("unlimited pacer should not block: 1000 Waits took %v", elapsed)
	}
}

func TestPacerRejectsUnpaceableRate(t *testing.T) {
	for name, rate := range map[string]float64{
		"negative":  -1,
		"too large": 2e9,
		"too small": 1e-12,
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := newPacer(rate); err == nil {
				t.Fatalf("newPacer(%v): expected error, got nil", rate)
			}
		})
	}
}

func TestPacerPositiveRatePaces(t *testing.T) {
	const rate = 200.0
	interval := time.Duration(float64(time.Second) / rate)
	p, err := newPacer(rate)
	if err != nil {
		t.Fatalf("newPacer(%v): %v", rate, err)
	}
	defer p.Stop()

	start := time.Now()
	for i := 0; i < 5; i++ {
		if err := p.Wait(context.Background()); err != nil {
			t.Fatalf("Wait #%d: %v", i, err)
		}
	}
	if elapsed := time.Since(start); elapsed < 3*interval {
		t.Fatalf("five Waits at %v/s took %v, want >= %v", rate, elapsed, 3*interval)
	}
}

func TestPacerWaitRespectsContextCancel(t *testing.T) {
	p, err := newPacer(1)
	if err != nil {
		t.Fatalf("newPacer(1): %v", err)
	}
	defer p.Stop()

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	start := time.Now()
	if err := p.Wait(ctx); err != context.Canceled {
		t.Fatalf("Wait on cancelled ctx: got %v, want context.Canceled", err)
	}
	if elapsed := time.Since(start); elapsed > 500*time.Millisecond {
		t.Fatalf("Wait on cancelled ctx blocked %v, want prompt return", elapsed)
	}
}
