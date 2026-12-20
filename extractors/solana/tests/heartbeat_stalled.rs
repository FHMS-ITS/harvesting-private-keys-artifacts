mod common;

use std::sync::Arc;
use std::time::Duration;

use solana_extractor::heartbeat::{self, Epoch, ProgressState};

#[test]
fn a_stalled_run_still_reports_every_interval_with_no_invented_eta() {
    let buf = common::capture_logs();
    let state = Arc::new(ProgressState::<Epoch>::new());

    heartbeat::spawn(Arc::clone(&state), Duration::from_millis(20)).expect("spawn heartbeat");

    std::thread::sleep(Duration::from_millis(80));
    let before_window = common::captured(&buf);
    assert!(
        before_window.contains("no window started yet"),
        "pre-window heartbeats must announce themselves, not stay silent: {before_window}"
    );

    state.begin_window_at(Epoch(300), 100, 199);
    std::thread::sleep(Duration::from_millis(120));

    let out = common::captured(&buf);
    println!("--- captured stalled-run output ---\n{out}---");

    assert!(
        out.contains("epoch=300"),
        "names the epoch it is stuck on: {out}"
    );
    assert!(
        out.contains("slots=0/100"),
        "a frozen slot count is the signal that this is stuck, not slow: {out}"
    );
    assert!(out.contains("sigs=0"), "nothing extracted yet: {out}");
    assert!(
        out.contains("eta=unknown"),
        "with no slots done there is no rate, so no ETA is invented: {out}"
    );

    let progress_lines = out.matches("extract progress epoch=300").count();
    assert!(
        progress_lines >= 2,
        "expected repeated heartbeats while stalled, saw {progress_lines}: {out}"
    );
}
