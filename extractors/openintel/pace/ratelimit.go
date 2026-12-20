package pace

import (
	"fmt"
	"math"
	"sync"
	"time"
)

func isFinite(x float64) bool { return !math.IsInf(x, 0) && !math.IsNaN(x) }

type RateLimiter struct {
	rate float64
	next float64
}

func NewRateLimiter(rate float64) *RateLimiter {
	if !(isFinite(rate) && rate > 0) {
		panic(fmt.Sprintf("rate must be finite and > 0, got %v", rate))
	}
	return &RateLimiter{rate: rate, next: math.Inf(-1)}
}

func (r *RateLimiter) Reserve(n uint64, now float64) float64 {
	start := math.Max(r.next, now)
	r.next = start + float64(n)/r.rate
	return math.Max(start-now, 0)
}

type Pacer struct {
	mu   sync.Mutex
	core *RateLimiter
	base time.Time
}

func NewPacer(rate float64) *Pacer {
	return &Pacer{core: NewRateLimiter(rate), base: time.Now()}
}

func (p *Pacer) Pace(n uint64) {
	p.mu.Lock()
	now := time.Since(p.base).Seconds()
	sleep := p.core.Reserve(n, now)
	p.mu.Unlock()
	if sleep > 0 {
		time.Sleep(time.Duration(sleep * float64(time.Second)))
	}
}

func CheckRate(rate float64) error {
	if isFinite(rate) && rate > 0 {
		return nil
	}
	return fmt.Errorf("must be finite and > 0, got %v", rate)
}
