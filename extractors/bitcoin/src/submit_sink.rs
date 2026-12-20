use anyhow::Result;
use std::time::Duration;

use crate::types::SigRecord;

#[derive(Debug, Clone, Copy, Default)]
pub struct SubmitOutcome {
    pub bundles: u64,
    pub accepted: u64,
    pub rejected: u64,
}

pub trait SubmitSink: Send {
    fn submit_block(
        &mut self,
        height: u32,
        sigs: &[SigRecord],
        deadline: Duration,
    ) -> Result<SubmitOutcome>;

    fn flush(&mut self) -> Result<()> {
        Ok(())
    }
}

pub struct RecordingSink {
    records: Vec<(u32, Vec<SigRecord>)>,
    fail_at: Option<u64>,
    seen: u64,
    fail_msg: String,
    bundles_counter: Option<prometheus::IntCounter>,
}

impl Default for RecordingSink {
    fn default() -> Self {
        Self {
            records: Vec::new(),
            fail_at: None,
            seen: 0,
            fail_msg: "rejected by recording sink".to_string(),
            bundles_counter: None,
        }
    }
}

impl RecordingSink {
    pub fn records(&self) -> &[(u32, Vec<SigRecord>)] {
        &self.records
    }

    pub fn fail_at(mut self, n: u64, msg: impl Into<String>) -> Self {
        self.fail_at = Some(n);
        self.fail_msg = msg.into();
        self
    }

    pub fn with_bundles_counter(mut self, counter: prometheus::IntCounter) -> Self {
        self.bundles_counter = Some(counter);
        self
    }
}

impl SubmitSink for RecordingSink {
    fn submit_block(
        &mut self,
        height: u32,
        sigs: &[SigRecord],
        _deadline: Duration,
    ) -> Result<SubmitOutcome> {
        self.seen += 1;
        if Some(self.seen) == self.fail_at {
            anyhow::bail!("{}", self.fail_msg);
        }
        let n = sigs.len() as u64;
        self.records.push((height, sigs.to_vec()));
        if let Some(c) = &self.bundles_counter {
            c.inc_by(n);
        }
        Ok(SubmitOutcome {
            bundles: n,
            accepted: n,
            rejected: 0,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_bytes::ByteBuf;

    use crate::classify::SigAlgo;

    fn fake_sig(h: u8) -> SigRecord {
        SigRecord {
            q: ByteBuf::from(vec![0x02; 33]),
            algo: SigAlgo::Ecdsa,
            h: ByteBuf::from(vec![h; 32]),
            r: ByteBuf::from(vec![1; 32]),
            s: ByteBuf::from(vec![1; 32]),
            tx: ByteBuf::from(vec![0; 32]),
            blk: 0,
            t: 0,
            sp: 11,
            ht: 1,
        }
    }

    const TEST_DEADLINE: Duration = Duration::from_secs(30);

    #[test]
    fn default_never_fails() {
        let mut sink = RecordingSink::default();
        for i in 0..5 {
            sink.submit_block(i, &[fake_sig(i as u8)], TEST_DEADLINE)
                .unwrap();
        }
        assert_eq!(sink.records().len(), 5);
    }

    #[test]
    fn fail_at_skips_only_the_nth_call() {
        let mut sink = RecordingSink::default().fail_at(2, "boom");
        sink.submit_block(10, &[fake_sig(1)], TEST_DEADLINE)
            .unwrap();
        let err = sink
            .submit_block(11, &[fake_sig(2)], TEST_DEADLINE)
            .unwrap_err();
        assert_eq!(err.to_string(), "boom");
        sink.submit_block(12, &[fake_sig(3)], TEST_DEADLINE)
            .unwrap();

        let recorded_heights: Vec<u32> = sink.records().iter().map(|(h, _)| *h).collect();
        assert_eq!(recorded_heights, vec![10, 12]);
    }
}
