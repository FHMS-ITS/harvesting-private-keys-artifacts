mod common;

use std::sync::Arc;
use std::time::Duration;

use solana_extractor::heartbeat::{self, Epoch, ProgressState};

#[test]
fn heartbeat_thread_logs_elapsed_eta_slots_and_sigs() {
    let buf = common::capture_logs();
    let state = Arc::new(ProgressState::<Epoch>::new());
    state.begin_window_labeled_at(Epoch(300), 100, 199, Duration::ZERO);
    state.record_slot(124, 42);

    heartbeat::spawn(Arc::clone(&state), Duration::from_millis(20)).expect("spawn heartbeat");
    std::thread::sleep(Duration::from_millis(150));

    let out = common::captured(&buf);
    println!("--- captured heartbeat output ---\n{out}---");

    assert!(
        !out.is_empty(),
        "the heartbeat thread emitted nothing at all"
    );
    assert!(out.contains("epoch=300"), "names the epoch: {out}");
    assert!(out.contains("slot=124"), "names the current slot: {out}");
    assert!(
        out.contains("slots=25/100"),
        "reports current/total slots unquoted: {out}"
    );
    assert!(out.contains("pct=25.0%"), "reports percent complete: {out}");
    assert!(out.contains("sigs=42"), "reports signatures so far: {out}");
    assert!(out.contains("elapsed="), "reports elapsed: {out}");
    assert!(out.contains("eta="), "reports an eta: {out}");
}
