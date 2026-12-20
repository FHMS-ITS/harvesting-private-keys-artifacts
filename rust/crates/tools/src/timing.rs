use std::cell::Cell;
use std::time::{Duration, Instant};

use hnp::{ReduceError, Reducer};
use num_bigint::BigInt;

use crate::error::TuneError;

pub struct TimingReducer<'a, R: Reducer + ?Sized> {
    inner: &'a R,
    last: Cell<Option<Duration>>,
}

impl<'a, R: Reducer + ?Sized> TimingReducer<'a, R> {
    pub fn new(inner: &'a R) -> Self {
        TimingReducer {
            inner,
            last: Cell::new(None),
        }
    }

    pub fn take_last(&self) -> Result<Duration, TuneError> {
        self.last.take().ok_or(TuneError::ReductionNotTimed)
    }
}

impl<'a, R: Reducer + ?Sized> Reducer for TimingReducer<'a, R> {
    fn reduce(&self, basis: &[Vec<BigInt>]) -> Result<Vec<Vec<BigInt>>, ReduceError> {
        let start = Instant::now();
        let out = self.inner.reduce(basis);
        self.last.set(Some(start.elapsed()));
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hnp::IdentityReducer;

    fn basis() -> Vec<Vec<BigInt>> {
        vec![
            vec![BigInt::from(1), BigInt::from(0)],
            vec![BigInt::from(0), BigInt::from(1)],
        ]
    }

    #[test]
    fn records_reduction_duration_and_delegates_output() {
        let inner = IdentityReducer;
        let timed = TimingReducer::new(&inner);

        let out = timed.reduce(&basis()).unwrap();
        assert_eq!(
            out,
            basis(),
            "delegates the inner reducer's output unchanged"
        );
        assert!(timed.take_last().is_ok(), "a duration was recorded");
    }

    #[test]
    fn take_last_without_a_reduction_is_an_error() {
        let inner = IdentityReducer;
        let timed = TimingReducer::new(&inner);
        assert!(matches!(
            timed.take_last(),
            Err(TuneError::ReductionNotTimed)
        ));
    }
}
