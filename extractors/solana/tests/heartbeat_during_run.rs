mod common;

use std::sync::Arc;
use std::time::Duration;

use solana_extractor::heartbeat::{self, Epoch, ProgressState};
use solana_extractor::progress::Progress;
use solana_extractor::sampling::{epoch_start_slot, PerKeyCounter};
use solana_extractor::source::{OldFaithfulSource, RawBlock, SourceError};
use solana_extractor::submit_sink::RecordingSink;

struct SlowSource {
    blocks: Vec<RawBlock>,
    delay: Duration,
}

impl OldFaithfulSource for SlowSource {
    fn stream_blocks(
        &self,
        start_slot: u64,
        end_slot: Option<u64>,
    ) -> Result<Box<dyn Iterator<Item = Result<RawBlock, SourceError>> + '_>, SourceError> {
        let delay = self.delay;
        Ok(Box::new(
            self.blocks
                .iter()
                .filter(move |b| b.slot >= start_slot && end_slot.is_none_or(|end| b.slot <= end))
                .cloned()
                .map(move |b| {
                    std::thread::sleep(delay);
                    Ok(b)
                }),
        ))
    }
}

#[test]
fn heartbeat_reports_progress_while_run_is_still_streaming() {
    let buf = common::capture_logs();

    let slots: Vec<u64> = (1..=4).map(|i| epoch_start_slot(5) + i * 1000).collect();
    let source = SlowSource {
        blocks: slots
            .iter()
            .map(|&slot| RawBlock {
                slot,
                raw_txs: vec![],
            })
            .collect(),
        delay: Duration::from_millis(60),
    };

    let state = Arc::new(ProgressState::<Epoch>::new());
    heartbeat::spawn(Arc::clone(&state), Duration::from_millis(25)).expect("spawn heartbeat");

    let sink = RecordingSink::default();
    let metrics =
        solana_extractor::metrics::Metrics::new(&prometheus::Registry::new()).expect("metrics");
    let mut progress = Progress::fresh();
    progress.last_extracted_slot = epoch_start_slot(5) - 1;
    let progress_path = std::env::temp_dir().join(format!(
        "solana-heartbeat-during-run-{}.json",
        std::process::id()
    ));

    solana_extractor::run(
        &source,
        &sink,
        &metrics,
        "solana",
        &mut progress,
        &progress_path,
        1,
        Some(5),
        Some(5),
        1,
        None,
        &mut PerKeyCounter::default(),
        &state,
        1,
        None,
        None,
        None,
    )
    .expect("run");

    let out = common::captured(&buf);
    println!("--- heartbeats emitted during run ---\n{out}---");
    let _ = std::fs::remove_file(&progress_path);

    let reported: std::collections::BTreeSet<&str> = out
        .lines()
        .filter_map(|l| l.split("slot=").nth(1))
        .filter_map(|rest| rest.split_whitespace().next())
        .collect();
    assert!(
        reported.len() >= 2,
        "heartbeat must track a moving cursor during the run, saw {reported:?}: {out}"
    );

    let mid_stream = slots[..slots.len() - 1]
        .iter()
        .any(|s| reported.contains(s.to_string().as_str()));
    assert!(
        mid_stream,
        "expected a heartbeat naming a slot from *before* the final block, saw {reported:?}"
    );
}
