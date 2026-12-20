pub mod shared;

use std::time::{Duration, Instant};

#[derive(Debug)]
pub struct RateLimiter {
    rate: f64,
    next: f64,
}

impl RateLimiter {
    pub fn new(rate: f64) -> Self {
        assert!(
            rate.is_finite() && rate > 0.0,
            "rate must be finite and > 0, got {rate}"
        );
        Self {
            rate,
            next: f64::NEG_INFINITY,
        }
    }

    pub fn reserve(&mut self, n: u64, now: f64) -> f64 {
        let start = self.next.max(now);
        self.next = start + n as f64 / self.rate;
        (start - now).max(0.0)
    }
}

#[derive(Debug)]
pub struct Pacer {
    core: RateLimiter,
    base: Instant,
}

impl Pacer {
    pub fn new(rate: f64) -> Self {
        Self {
            core: RateLimiter::new(rate),
            base: Instant::now(),
        }
    }

    pub fn pace(&mut self, n: u64) {
        let now = self.base.elapsed().as_secs_f64();
        let sleep = self.core.reserve(n, now);
        if sleep > 0.0 {
            std::thread::sleep(Duration::from_secs_f64(sleep));
        }
    }
}

#[cfg(feature = "async")]
#[derive(Debug)]
pub struct AsyncPacer {
    core: RateLimiter,
    base: Instant,
}

#[cfg(feature = "async")]
impl AsyncPacer {
    pub fn new(rate: f64) -> Self {
        Self {
            core: RateLimiter::new(rate),
            base: Instant::now(),
        }
    }

    pub async fn pace(&mut self, n: u64) {
        let now = self.base.elapsed().as_secs_f64();
        let sleep = self.core.reserve(n, now);
        if sleep > 0.0 {
            tokio::time::sleep(Duration::from_secs_f64(sleep)).await;
        }
    }
}

pub fn check_rate(rate: f64) -> Result<(), String> {
    if rate.is_finite() && rate > 0.0 {
        Ok(())
    } else {
        Err(format!("must be finite and > 0, got {rate}"))
    }
}

#[cfg(test)]
mod tests {
    use super::{check_rate, RateLimiter};

    fn approx(a: f64, b: f64) {
        assert!((a - b).abs() < 1e-9, "expected {b}, got {a}");
    }

    #[test]
    fn first_batch_never_waits() {
        let mut r = RateLimiter::new(100.0);
        approx(r.reserve(50, 0.0), 0.0);
    }

    #[test]
    fn paces_a_fast_producer_to_the_rate() {
        let mut r = RateLimiter::new(100.0);
        approx(r.reserve(50, 0.0), 0.0);
        approx(r.reserve(50, 0.1), 0.4);
        approx(r.reserve(100, 1.0), 0.0);
    }

    #[test]
    fn a_slow_producer_accrues_no_burst_credit() {
        let mut r = RateLimiter::new(100.0);
        approx(r.reserve(10, 0.0), 0.0);
        approx(r.reserve(1000, 5.0), 0.0);
        approx(r.reserve(100, 5.0), 10.0);
    }

    #[test]
    fn batch_larger_than_one_second_is_handled() {
        let mut r = RateLimiter::new(100.0);
        approx(r.reserve(1000, 0.0), 0.0);
        approx(r.reserve(1, 0.0), 10.0);
    }

    #[test]
    #[should_panic]
    fn rejects_non_positive_rate() {
        RateLimiter::new(0.0);
    }

    #[test]
    fn check_rate_accepts_positive_finite() {
        assert!(check_rate(1.0).is_ok());
    }

    #[test]
    fn check_rate_rejects_zero_negative_and_non_finite() {
        assert!(check_rate(0.0).is_err());
        assert!(check_rate(-1.0).is_err());
        assert!(check_rate(f64::NAN).is_err());
        assert!(check_rate(f64::INFINITY).is_err());
    }

    #[test]
    fn reserve_waits_match_hand_derived_arithmetic() {
        let mut r = RateLimiter::new(10.0);

        approx(r.reserve(5, 100.0), 0.0);

        approx(r.reserve(3, 100.2), 0.3);

        approx(r.reserve(2, 100.8), 0.0);

        approx(r.reserve(10, 200.0), 0.0);

        approx(r.reserve(5, 200.0), 1.0);
    }

    #[test]
    fn empty_charge_never_sleeps_from_a_fresh_pacer_but_holds_a_reservation() {
        let mut r = RateLimiter::new(100.0);
        approx(r.reserve(0, 0.0), 0.0);
        approx(r.reserve(100, 0.0), 0.0);
        approx(r.reserve(0, 0.0), 1.0);
    }
}
