mod common;

use std::time::Duration;

use solana_extractor::heartbeat::{log_snapshot, Epoch, Snapshot};

#[test]
fn the_heartbeat_line_renders_every_field_by_value() {
    let buf = common::capture_logs();

    log_snapshot(&Snapshot {
        label: Epoch(300),
        cursor: 129_601_234,
        slots_done: 1234,
        slots_total: 432_000,
        sigs: 8432,
        elapsed: Duration::from_secs(7440),
        eta: Some(Duration::from_secs(6420)),
    });

    let out = common::captured(&buf);
    println!("--- rendered line ---\n{out}---");

    let line = out
        .lines()
        .find(|l| l.contains("epoch=300"))
        .unwrap_or_else(|| panic!("no line for epoch 300: {out}"));

    assert!(line.contains("slot=129601234"), "{line}");
    assert!(line.contains("slots=1234/432000"), "{line}");
    assert!(line.contains("pct=0.3%"), "{line}");
    assert!(line.contains("sigs=8432"), "{line}");
    assert!(
        line.contains("elapsed=2h04m"),
        "elapsed must render its real value, not a placeholder: {line}"
    );
    assert!(
        line.contains("eta=1h47m"),
        "eta must render its real value, not a placeholder: {line}"
    );
}

#[test]
fn an_absent_eta_renders_as_unknown_without_flattening_the_rest() {
    let buf = common::capture_logs();

    log_snapshot(&Snapshot {
        label: Epoch(42),
        cursor: 18_143_999,
        slots_done: 0,
        slots_total: 432_000,
        sigs: 0,
        elapsed: Duration::from_secs(3723),
        eta: None,
    });

    let out = common::captured(&buf);
    let line = out
        .lines()
        .find(|l| l.contains("epoch=42"))
        .unwrap_or_else(|| panic!("no line for epoch 42: {out}"));

    assert!(line.contains("eta=unknown"), "{line}");
    assert!(line.contains("slots=0/432000"), "{line}");
    assert!(line.contains("pct=0.0%"), "{line}");
    assert!(
        line.contains("elapsed=1h02m"),
        "elapsed keeps climbing and keeps rendering while stalled: {line}"
    );
}
