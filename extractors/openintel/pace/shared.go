package pace

import (
	"errors"
	"fmt"
	"math"
	"os"
	"strings"
	"sync"
	"time"
)

const SharedPotKey = "bn:extractor:shared-pot"

const (
	leaseSeconds    = 0.25
	storeTimeout    = 250 * time.Millisecond
	backoff         = 100 * time.Millisecond
	breakerCooldown = 5.0
)

type FailMode int

const (
	FailClosed FailMode = iota
	FailOpen
)

func (m FailMode) String() string {
	switch m {
	case FailClosed:
		return "closed"
	case FailOpen:
		return "open"
	default:
		return fmt.Sprintf("FailMode(%d)", int(m))
	}
}

func ParseFailMode(s string) (FailMode, error) {
	switch strings.TrimSpace(s) {
	case "closed":
		return FailClosed, nil
	case "open":
		return FailOpen, nil
	default:
		return 0, fmt.Errorf("must be 'open' or 'closed', got %q", s)
	}
}

const (
	SharedPotURLEnv      = "BN_EXTRACTOR_SHARED_POT_URL"
	SharedPotFailModeEnv = "BN_EXTRACTOR_SHARED_POT_FAIL_MODE"
)

type SharedPotConfig struct {
	URL      string
	FailMode FailMode
}

func SharedPotConfigFromEnv() (*SharedPotConfig, error) {
	url, urlSet := os.LookupEnv(SharedPotURLEnv)
	failModeRaw, failModeSet := os.LookupEnv(SharedPotFailModeEnv)
	if !urlSet {
		if failModeSet {
			return nil, fmt.Errorf(
				"%s is set but %s is not — a shared-pot fail-mode has no effect without a URL",
				SharedPotFailModeEnv, SharedPotURLEnv)
		}
		return nil, nil
	}
	trimmed := strings.TrimSpace(url)
	if trimmed == "" {
		return nil, fmt.Errorf("%s is set but empty/whitespace", SharedPotURLEnv)
	}
	failMode := FailClosed
	if failModeSet {
		parsed, err := ParseFailMode(failModeRaw)
		if err != nil {
			return nil, fmt.Errorf("%s %w", SharedPotFailModeEnv, err)
		}
		failMode = parsed
	}
	return &SharedPotConfig{URL: trimmed, FailMode: failMode}, nil
}

type Lease struct {
	Granted uint64
	Rate    float64
}

type StoreError struct {
	Fatal bool
	Msg   string
}

func (e *StoreError) Error() string {
	kind := "transient"
	if e.Fatal {
		kind = "fatal"
	}
	return fmt.Sprintf("%s shared-pot store error: %s", kind, e.Msg)
}

func transientErr(msg string) *StoreError { return &StoreError{Fatal: false, Msg: msg} }
func fatalErr(msg string) *StoreError     { return &StoreError{Fatal: true, Msg: msg} }

type TokenStore interface {
	Lease(want uint64) (Lease, error)
}

type Timer interface {
	Now() float64
	Sleep(secs float64)
}

type RealTimer struct{ base time.Time }

func NewRealTimer() *RealTimer { return &RealTimer{base: time.Now()} }

func (t *RealTimer) Now() float64 { return time.Since(t.base).Seconds() }
func (t *RealTimer) Sleep(secs float64) {
	if secs > 0 {
		time.Sleep(time.Duration(secs * float64(time.Second)))
	}
}

type MetricsSink interface {
	SetDegraded(degraded bool)
	IncStoreErrors()
}

type NoopSink struct{}

func (NoopSink) SetDegraded(bool) {}
func (NoopSink) IncStoreErrors()  {}

type sharedState struct {
	local         uint64
	lastRate      float64
	haveRate      bool
	failMode      FailMode
	degraded      bool
	degradedUntil float64
	storeErrors   uint64
}

func newSharedState(fm FailMode) sharedState { return sharedState{failMode: fm} }

func (s *sharedState) breakerSkip(now float64) bool {
	return s.degraded && now < s.degradedUntil
}

func (s *sharedState) wantFor(need uint64) uint64 {
	if !s.haveRate {
		return need
	}
	w := uint64(math.Round(s.lastRate * leaseSeconds))
	if w < 1 {
		w = 1
	}
	if w < need {
		w = need
	}
	return w
}

type leaseAction int

const (
	actRetry leaseAction = iota
	actSleep
)

func (s *sharedState) onLease(l Lease, n uint64) (leaseAction, float64) {
	s.lastRate = l.Rate
	s.haveRate = true
	if l.Granted == 0 {
		need := n - s.local
		return actSleep, float64(need) / l.Rate
	}
	s.local += l.Granted
	return actRetry, 0
}

type transientAction int

const (
	transientSleepRetry transientAction = iota
	transientProceed
)

func (s *sharedState) onTransient(now float64) (transientAction, float64) {
	s.storeErrors++
	s.degraded = true
	if s.failMode == FailClosed {
		return transientSleepRetry, backoff.Seconds()
	}
	s.degradedUntil = now + breakerCooldown
	return transientProceed, 0
}

func (s *sharedState) onSuccess() {
	s.degraded = false
	s.degradedUntil = 0
}

type SharedPacer struct {
	store   TokenStore
	timer   Timer
	metrics MetricsSink

	mu      sync.Mutex
	cond    *sync.Cond
	st      sharedState
	leasing bool
}

func NewSharedPacer(store TokenStore, timer Timer, fm FailMode, metrics MetricsSink) *SharedPacer {
	p := &SharedPacer{store: store, timer: timer, metrics: metrics, st: newSharedState(fm)}
	p.cond = sync.NewCond(&p.mu)
	return p
}

func (p *SharedPacer) IsDegraded() bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.st.degraded
}

func (p *SharedPacer) StoreErrors() uint64 {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.st.storeErrors
}

func (p *SharedPacer) Charge(n uint64) error {
	if n == 0 {
		return nil
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	for {
		now := p.timer.Now()
		if p.st.breakerSkip(now) {
			return nil
		}
		if p.st.local >= n {
			p.st.local -= n
			return nil
		}
		if p.leasing {
			p.cond.Wait()
			continue
		}

		p.leasing = true
		need := n - p.st.local
		want := p.st.wantFor(need)
		p.mu.Unlock()
		lease, err := p.store.Lease(want)
		p.mu.Lock()
		p.leasing = false
		p.cond.Broadcast()

		if err == nil {
			p.st.onSuccess()
			p.metrics.SetDegraded(false)
			if action, secs := p.st.onLease(lease, n); action == actSleep {
				p.sleepOffLock(secs)
			}
			continue
		}

		var se *StoreError
		if !errors.As(err, &se) {
			p.st.storeErrors++
			p.metrics.IncStoreErrors()
			return fmt.Errorf("shared pot: unexpected store error: %w", err)
		}
		if se.Fatal {
			p.st.storeErrors++
			p.metrics.IncStoreErrors()
			return se
		}
		p.metrics.IncStoreErrors()
		action, secs := p.st.onTransient(now)
		p.metrics.SetDegraded(true)
		if action == transientProceed {
			return nil
		}
		p.sleepOffLock(secs)
	}
}

func (p *SharedPacer) sleepOffLock(secs float64) {
	p.mu.Unlock()
	p.timer.Sleep(secs)
	p.mu.Lock()
}
