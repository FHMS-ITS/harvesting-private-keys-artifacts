use thiserror::Error;

#[derive(Debug, Default)]
pub struct ZeroVerifiedTripwire {
    window_verified: u64,
    window_attempted: u64,
}

#[derive(Debug, Error)]
#[error(
    "checkpoint processed {attempted} signature(s) and verified 0 — the run \
     is producing only orphans, which means a wrong --source, a wrong fork \
     id, or a mis-set/unimplemented sighash variant such as SIGHASH_FORKID \
     (BCH/BSV/BTG). No biased-nonce data can come from this configuration; \
     aborting rather than completing a silent no-op run."
)]
pub struct ZeroVerifiedError {
    pub attempted: u64,
}

impl ZeroVerifiedTripwire {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn observe_block(&mut self, verified: usize, unverified_attempts: usize) {
        self.window_verified += verified as u64;
        self.window_attempted += verified as u64 + unverified_attempts as u64;
    }

    pub fn checkpoint(&mut self) -> Result<(), ZeroVerifiedError> {
        let verified = self.window_verified;
        let attempted = self.window_attempted;
        self.window_verified = 0;
        self.window_attempted = 0;

        if attempted >= 1 && verified == 0 {
            Err(ZeroVerifiedError { attempted })
        } else {
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn verified_window_passes() {
        let mut tw = ZeroVerifiedTripwire::new();
        tw.observe_block(3, 1);
        tw.observe_block(0, 2);
        assert!(
            tw.checkpoint().is_ok(),
            "a window that verified anything passes"
        );
    }

    #[test]
    fn zero_verified_window_with_attempts_aborts_naming_forkid() {
        let mut tw = ZeroVerifiedTripwire::new();
        tw.observe_block(0, 5);
        tw.observe_block(0, 4);
        let err = tw
            .checkpoint()
            .expect_err("zero-verified window must abort");
        assert_eq!(err.attempted, 9, "attempted == total verification attempts");
        let msg = err.to_string();
        assert!(
            msg.contains("SIGHASH_FORKID"),
            "names FORKID as a likely cause: {msg}"
        );
        assert!(
            msg.contains("verified 0"),
            "states the zero-verified condition: {msg}"
        );
    }

    #[test]
    fn empty_window_passes() {
        let mut tw = ZeroVerifiedTripwire::new();
        tw.observe_block(0, 0);
        assert!(
            tw.checkpoint().is_ok(),
            "a window with no attempts cannot trip"
        );
    }

    #[test]
    fn window_resets_between_checkpoints() {
        let mut tw = ZeroVerifiedTripwire::new();
        tw.observe_block(5, 0);
        assert!(tw.checkpoint().is_ok());
        tw.observe_block(0, 2);
        assert!(
            tw.checkpoint().is_err(),
            "a later zero-verified window must trip even after an earlier good one",
        );
    }
}
