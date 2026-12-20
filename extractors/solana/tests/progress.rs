use solana_extractor::heartbeat::ProgressState;
use solana_extractor::progress::Progress;
use solana_extractor::sampling::PerKeyCounter;
use solana_extractor::source::{FakeSource, RawBlock};
use solana_extractor::submit_sink::RecordingSink;
use std::sync::atomic::{AtomicU64, Ordering};

fn test_metrics() -> solana_extractor::metrics::Metrics {
    solana_extractor::metrics::Metrics::new(&prometheus::Registry::new()).expect("register metrics")
}

fn tmp_progress_path() -> std::path::PathBuf {
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let n = COUNTER.fetch_add(1, Ordering::SeqCst);
    let mut p = std::env::temp_dir();
    p.push(format!(
        "solana-extractor-run-progress-{}-{}.json",
        std::process::id(),
        n,
    ));
    p
}

fn block_at(slot: u64) -> RawBlock {
    RawBlock {
        slot,
        raw_txs: vec![],
    }
}

#[test]
fn resumes_from_last_extracted_slot_and_checkpoints_to_disk() {
    let progress_path = tmp_progress_path();
    let _ = std::fs::remove_file(&progress_path);

    let mut seed = Progress::fresh();
    seed.last_extracted_slot = 100;
    solana_extractor::progress::save(&progress_path, &seed).expect("seed progress.json");

    let blocks = (90..=105).map(block_at).collect();
    let fake = FakeSource {
        blocks,
        ..Default::default()
    };
    let sink = RecordingSink::default();
    let metrics = test_metrics();
    let mut key_counter = PerKeyCounter::default();

    let mut progress = solana_extractor::progress::load(&progress_path)
        .expect("load")
        .expect("progress.json exists");
    solana_extractor::run(
        &fake,
        &sink,
        &metrics,
        "solana",
        &mut progress,
        &progress_path,
        1,
        None,
        None,
        1,
        None,
        &mut key_counter,
        &ProgressState::new(),
        1,
        None,
        None,
        None,
    )
    .expect("run");

    let slots: Vec<u64> = sink.calls().iter().map(|(slot, _)| *slot).collect();
    assert_eq!(
        slots,
        (101..=105).collect::<Vec<u64>>(),
        "only slots after the resume point are (re-)extracted"
    );

    let on_disk = solana_extractor::progress::load(&progress_path)
        .expect("load")
        .expect("progress.json still exists");
    assert!(
        on_disk.last_extracted_slot >= 105,
        "progress.json reflects the new cursor after the run"
    );

    let _ = std::fs::remove_file(&progress_path);
}
