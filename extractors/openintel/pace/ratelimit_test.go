package pace

import (
	"math"
	"testing"
)

func approx(t *testing.T, got, want float64) {
	t.Helper()
	if math.Abs(got-want) >= 1e-9 {
		t.Fatalf("expected %v, got %v", want, got)
	}
}

func TestReserve_FirstBatchNeverWaits(t *testing.T) {
	r := NewRateLimiter(100.0)
	approx(t, r.Reserve(50, 0.0), 0.0)
}

func TestReserve_PacesAFastProducerToTheRate(t *testing.T) {
	r := NewRateLimiter(100.0)
	approx(t, r.Reserve(50, 0.0), 0.0)
	approx(t, r.Reserve(50, 0.1), 0.4)
	approx(t, r.Reserve(100, 1.0), 0.0)
}

func TestReserve_SlowProducerAccruesNoBurstCredit(t *testing.T) {
	r := NewRateLimiter(100.0)
	approx(t, r.Reserve(10, 0.0), 0.0)
	approx(t, r.Reserve(1000, 5.0), 0.0)
	approx(t, r.Reserve(100, 5.0), 10.0)
}

func TestReserve_BatchLargerThanOneSecondIsHandled(t *testing.T) {
	r := NewRateLimiter(100.0)
	approx(t, r.Reserve(1000, 0.0), 0.0)
	approx(t, r.Reserve(1, 0.0), 10.0)
}

func TestNewRateLimiter_RejectsNonPositiveRate(t *testing.T) {
	for _, bad := range []float64{0.0, -1.0, math.NaN(), math.Inf(1)} {
		func() {
			defer func() {
				if recover() == nil {
					t.Fatalf("NewRateLimiter(%v) must panic", bad)
				}
			}()
			NewRateLimiter(bad)
		}()
	}
}

func TestCheckRate(t *testing.T) {
	if err := CheckRate(1.0); err != nil {
		t.Fatalf("CheckRate(1.0) = %v, want nil", err)
	}
	for _, bad := range []float64{0.0, -1.0, math.NaN(), math.Inf(1)} {
		if err := CheckRate(bad); err == nil {
			t.Fatalf("CheckRate(%v) = nil, want error", bad)
		}
	}
}

func TestReserve_WaitsMatchHandDerivedArithmetic(t *testing.T) {
	r := NewRateLimiter(10.0)
	approx(t, r.Reserve(5, 100.0), 0.0)
	approx(t, r.Reserve(3, 100.2), 0.3)
	approx(t, r.Reserve(2, 100.8), 0.0)
	approx(t, r.Reserve(10, 200.0), 0.0)
	approx(t, r.Reserve(5, 200.0), 1.0)
}

func TestReserve_EmptyChargeHoldsAReservation(t *testing.T) {
	r := NewRateLimiter(100.0)
	approx(t, r.Reserve(0, 0.0), 0.0)
	approx(t, r.Reserve(100, 0.0), 0.0)
	approx(t, r.Reserve(0, 0.0), 1.0)
}
