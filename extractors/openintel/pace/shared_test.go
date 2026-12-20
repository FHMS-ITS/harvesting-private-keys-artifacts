package pace

import (
	"errors"
	"math"
	"os"
	"sync"
	"testing"
	"time"
)

type fakeClock struct {
	mu sync.Mutex
	t  float64
}

func (c *fakeClock) now() float64 {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}
func (c *fakeClock) advance(d float64) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if d > 0 {
		c.t += d
	}
}
func (c *fakeClock) set(v float64) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = v
}

type fakeTimer struct{ clk *fakeClock }

func (t *fakeTimer) Now() float64       { return t.clk.now() }
func (t *fakeTimer) Sleep(secs float64) { t.clk.advance(secs) }

type forced int

const (
	forceTransient forced = iota
	forceFatal
)

type bucketStore struct {
	clk      *fakeClock
	tokens   float64
	rate     float64
	maxBurst float64
	last     float64
	forcedQ  []forced
	calls    int
}

func (s *bucketStore) force(seq ...forced) { s.forcedQ = append(s.forcedQ, seq...) }

func (s *bucketStore) Lease(want uint64) (Lease, error) {
	s.calls++
	if len(s.forcedQ) > 0 {
		f := s.forcedQ[0]
		s.forcedQ = s.forcedQ[1:]
		switch f {
		case forceTransient:
			return Lease{}, transientErr("forced")
		case forceFatal:
			return Lease{}, fatalErr("forced")
		}
	}
	now := s.clk.now()
	elapsed := now - s.last
	if elapsed < 0 {
		elapsed = 0
	}
	s.last = now
	s.tokens = math.Min(s.tokens+s.rate*elapsed, s.maxBurst)
	granted := math.Min(float64(want), math.Floor(s.tokens))
	s.tokens -= granted
	return Lease{Granted: uint64(granted), Rate: s.rate}, nil
}

func setup(rate, maxBurst, startTokens float64, mode FailMode) (*fakeClock, *bucketStore, *SharedPacer) {
	clk := &fakeClock{}
	store := &bucketStore{clk: clk, tokens: startTokens, rate: rate, maxBurst: maxBurst, last: 0}
	pacer := NewSharedPacer(store, &fakeTimer{clk: clk}, mode, NoopSink{})
	return clk, store, pacer
}

func TestParseFailMode(t *testing.T) {
	if m, err := ParseFailMode("closed"); err != nil || m != FailClosed {
		t.Fatalf(`ParseFailMode("closed") = %v,%v`, m, err)
	}
	if m, err := ParseFailMode(" open "); err != nil || m != FailOpen {
		t.Fatalf(`ParseFailMode(" open ") = %v,%v`, m, err)
	}
	for _, bad := range []string{"Open", "", "halfopen"} {
		if _, err := ParseFailMode(bad); err == nil {
			t.Fatalf("ParseFailMode(%q) must error", bad)
		}
	}
	var zero FailMode
	if zero != FailClosed {
		t.Fatalf("zero FailMode must be FailClosed")
	}
}

func TestSharedPotConfigFromEnv(t *testing.T) {
	os.Unsetenv(SharedPotURLEnv)
	os.Unsetenv(SharedPotFailModeEnv)
	t.Cleanup(func() {
		os.Unsetenv(SharedPotURLEnv)
		os.Unsetenv(SharedPotFailModeEnv)
	})

	if cfg, err := SharedPotConfigFromEnv(); err != nil || cfg != nil {
		t.Fatalf("unset URL: want (nil,nil), got (%v,%v)", cfg, err)
	}
	os.Setenv(SharedPotFailModeEnv, "open")
	if _, err := SharedPotConfigFromEnv(); err == nil {
		t.Fatal("fail-mode without URL must be fatal")
	}
	os.Unsetenv(SharedPotFailModeEnv)
	os.Setenv(SharedPotURLEnv, "redis://shared-pot:6379")
	cfg, err := SharedPotConfigFromEnv()
	if err != nil || cfg == nil {
		t.Fatalf("URL set: unexpected err=%v cfg=%v", err, cfg)
	}
	if cfg.URL != "redis://shared-pot:6379" || cfg.FailMode != FailClosed {
		t.Fatalf("URL set: got %+v", cfg)
	}
	os.Setenv(SharedPotFailModeEnv, "open")
	if cfg, err := SharedPotConfigFromEnv(); err != nil || cfg.FailMode != FailOpen {
		t.Fatalf("explicit open: err=%v cfg=%+v", err, cfg)
	}
	os.Setenv(SharedPotFailModeEnv, "banana")
	if _, err := SharedPotConfigFromEnv(); err == nil {
		t.Fatal("invalid fail-mode must be fatal")
	}
	os.Unsetenv(SharedPotFailModeEnv)
	os.Setenv(SharedPotURLEnv, "   ")
	if _, err := SharedPotConfigFromEnv(); err == nil {
		t.Fatal("whitespace URL must be fatal")
	}
}

func TestWantForBatchesOnceRateIsKnown(t *testing.T) {
	s := newSharedState(FailClosed)
	if got := s.wantFor(3); got != 3 {
		t.Fatalf("before any lease, want exactly need: got %d", got)
	}
	s.haveRate = true
	s.lastRate = 100.0
	if got := s.wantFor(3); got != 25 {
		t.Fatalf("rate known: want round(100*0.25)=25, got %d", got)
	}
	if got := s.wantFor(40); got != 40 {
		t.Fatalf("a big block overrides the batch size: got %d", got)
	}
}

func TestChargeHotPathSpendsFromLocalLease(t *testing.T) {
	_, store, pacer := setup(100.0, 100.0, 100.0, FailClosed)
	mustCharge(t, pacer, 1)
	if store.calls != 1 {
		t.Fatalf("after first charge: calls=%d want 1", store.calls)
	}
	mustCharge(t, pacer, 1)
	if store.calls != 2 || pacer.st.local != 24 {
		t.Fatalf("after second charge: calls=%d local=%d want 2,24", store.calls, pacer.st.local)
	}
	for i := 0; i < 24; i++ {
		mustCharge(t, pacer, 1)
	}
	if store.calls != 2 || pacer.st.local != 0 {
		t.Fatalf("after draining local: calls=%d local=%d want 2,0", store.calls, pacer.st.local)
	}
}

func TestChargeEmptyPotSleepsFairShareThenRetries(t *testing.T) {
	clk, _, pacer := setup(10.0, 100.0, 0.0, FailClosed)
	mustCharge(t, pacer, 5)
	if clk.now() < 0.5-1e-9 {
		t.Fatalf("expected ~0.5s slept, got %v", clk.now())
	}
	if pacer.st.local != 0 {
		t.Fatalf("local=%d want 0 after spending exactly 5", pacer.st.local)
	}
}

func TestChargeBigBlockLargerThanALeaseIsServed(t *testing.T) {
	_, _, pacer := setup(1000.0, 1000.0, 1000.0, FailClosed)
	mustCharge(t, pacer, 1)
	mustCharge(t, pacer, 500)
	if pacer.st.local > 1000 {
		t.Fatalf("local=%d must stay within burst", pacer.st.local)
	}
}

func TestChargeFailClosedBlocksThroughTransientThenServes(t *testing.T) {
	_, store, pacer := setup(100.0, 100.0, 100.0, FailClosed)
	store.force(forceTransient, forceTransient)
	if err := pacer.Charge(1); err != nil {
		t.Fatalf("fail-closed must block+retry, never propagate a transient: %v", err)
	}
	if store.calls != 3 {
		t.Fatalf("calls=%d want 3 (2 forced + 1 success)", store.calls)
	}
	if pacer.StoreErrors() != 2 {
		t.Fatalf("StoreErrors=%d want 2", pacer.StoreErrors())
	}
	if pacer.IsDegraded() {
		t.Fatal("degraded must clear on the eventual success")
	}
}

func TestChargeFailOpenLatchesBreakerAndProceeds(t *testing.T) {
	clk, store, pacer := setup(100.0, 100.0, 100.0, FailOpen)
	store.force(forceTransient)
	mustCharge(t, pacer, 5)
	if pacer.st.local != 0 {
		t.Fatalf("fail-open must not debit local: local=%d", pacer.st.local)
	}
	if !pacer.IsDegraded() {
		t.Fatal("breaker must latch degraded")
	}
	callsAfter := store.calls
	mustCharge(t, pacer, 5)
	if store.calls != callsAfter {
		t.Fatalf("breaker must skip the store while cooling: calls=%d want %d", store.calls, callsAfter)
	}
	clk.set(clk.now() + breakerCooldown + 0.001)
	mustCharge(t, pacer, 5)
	if store.calls <= callsAfter {
		t.Fatal("breaker must half-open and re-probe after cooldown")
	}
	if pacer.IsDegraded() {
		t.Fatal("must recover on the successful re-probe")
	}
}

func TestChargeFatalPropagatesInBothModes(t *testing.T) {
	for _, mode := range []FailMode{FailClosed, FailOpen} {
		_, store, pacer := setup(100.0, 100.0, 100.0, mode)
		store.force(forceFatal)
		err := pacer.Charge(1)
		var se *StoreError
		if !errors.As(err, &se) || !se.Fatal {
			t.Fatalf("fatal must fail loud in %v: got %v", mode, err)
		}
	}
}

type probeStore struct {
	rate      float64
	grantEach uint64
	holdEach  time.Duration

	mu       sync.Mutex
	inFlight int
	maxIn    int
	granted  uint64
}

func (s *probeStore) Lease(want uint64) (Lease, error) {
	s.mu.Lock()
	s.inFlight++
	if s.inFlight > s.maxIn {
		s.maxIn = s.inFlight
	}
	g := want
	if g > s.grantEach {
		g = s.grantEach
	}
	s.granted += g
	s.mu.Unlock()

	if s.holdEach > 0 {
		time.Sleep(s.holdEach)
	}

	s.mu.Lock()
	s.inFlight--
	s.mu.Unlock()
	return Lease{Granted: g, Rate: s.rate}, nil
}

func (s *probeStore) MaxInFlight() int { s.mu.Lock(); defer s.mu.Unlock(); return s.maxIn }
func (s *probeStore) Granted() uint64  { s.mu.Lock(); defer s.mu.Unlock(); return s.granted }

func TestSharedPacerConcurrentChargesSingleFlightNoOverdraw(t *testing.T) {
	const N, M = 8, 200
	store := &probeStore{rate: 1e9, grantEach: 1000, holdEach: 200 * time.Microsecond}
	pacer := NewSharedPacer(store, NewRealTimer(), FailClosed, NoopSink{})

	var wg sync.WaitGroup
	for i := 0; i < N; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < M; j++ {
				if err := pacer.Charge(1); err != nil {
					t.Errorf("charge: %v", err)
					return
				}
			}
		}()
	}
	wg.Wait()

	if got := store.MaxInFlight(); got != 1 {
		t.Fatalf("single-flight violated: max concurrent leases = %d, want 1", got)
	}
	if consumed := uint64(N * M); store.Granted() < consumed {
		t.Fatalf("over-draw: consumed %d > granted %d", consumed, store.Granted())
	}
}

func mustCharge(t *testing.T, p *SharedPacer, n uint64) {
	t.Helper()
	if err := p.Charge(n); err != nil {
		t.Fatalf("Charge(%d): %v", n, err)
	}
}
