use solana_extractor::heartbeat::{Epoch, ProgressState};
use solana_extractor::progress::Progress;
use solana_extractor::sampling::{
    epoch_end_slot, epoch_start_slot, slot_to_epoch, PerKeyCounter, SLOTS_PER_EPOCH,
};
use solana_extractor::source::{FakeSource, RawBlock};
use solana_extractor::submit_sink::{RecordingSink, SubmitSink};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

use biased_nonces_schemas::biased_nonces::v1::Bundle;
use ed25519_dalek::{Signer, SigningKey};
use rand::rngs::OsRng;
use solana_message::{legacy::Message, MessageHeader};
use solana_pubkey::Pubkey;

fn signed_block(signing_key: &SigningKey, slot: u64) -> RawBlock {
    let signer_pubkey = Pubkey::new_from_array(signing_key.verifying_key().to_bytes());
    let message = Message {
        header: MessageHeader {
            num_required_signatures: 1,
            num_readonly_signed_accounts: 0,
            num_readonly_unsigned_accounts: 0,
        },
        account_keys: vec![signer_pubkey],
        recent_blockhash: solana_hash::Hash::new_from_array([9u8; 32]),
        instructions: vec![],
    };
    let message_bytes = bincode::serialize(&message).expect("serialize legacy message");
    let sig = signing_key.sign(&message_bytes);
    let mut raw = vec![1u8];
    raw.extend_from_slice(&sig.to_bytes());
    raw.extend_from_slice(&message_bytes);
    RawBlock {
        slot,
        raw_txs: vec![raw],
    }
}

struct ConcurrencyProbeSink {
    in_flight: AtomicUsize,
    max_in_flight: AtomicUsize,
    hold: std::time::Duration,
}

impl ConcurrencyProbeSink {
    fn new(hold: std::time::Duration) -> Self {
        Self {
            in_flight: AtomicUsize::new(0),
            max_in_flight: AtomicUsize::new(0),
            hold,
        }
    }
}

impl SubmitSink for ConcurrencyProbeSink {
    fn submit_slot(&self, _slot: u64, _bundles: &[Bundle]) -> Result<(), String> {
        let now = self.in_flight.fetch_add(1, Ordering::SeqCst) + 1;
        self.max_in_flight.fetch_max(now, Ordering::SeqCst);
        std::thread::sleep(self.hold);
        self.in_flight.fetch_sub(1, Ordering::SeqCst);
        Ok(())
    }
}

fn submitted_by_slot(sink: &RecordingSink) -> std::collections::BTreeMap<u64, Vec<Bundle>> {
    sink.calls().into_iter().collect()
}

fn test_metrics() -> solana_extractor::metrics::Metrics {
    solana_extractor::metrics::Metrics::new(&prometheus::Registry::new()).expect("register metrics")
}

fn block_at(slot: u64) -> RawBlock {
    RawBlock {
        slot,
        raw_txs: vec![],
    }
}

fn tmp_progress_path() -> std::path::PathBuf {
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let n = COUNTER.fetch_add(1, Ordering::SeqCst);
    let mut p = std::env::temp_dir();
    p.push(format!(
        "solana-extractor-run-test-progress-{}-{}.json",
        std::process::id(),
        n,
    ));
    p
}

fn fresh_progress(last_extracted_slot: u64) -> Progress {
    let mut p = Progress::fresh();
    p.last_extracted_slot = last_extracted_slot;
    p
}

#[test]
fn catch_up_loop_consumes_from_last_extracted_slot_onward_then_stops() {
    let fake = FakeSource {
        blocks: vec![block_at(100), block_at(101), block_at(102)],
        ..Default::default()
    };
    let sink = RecordingSink::default();
    let metrics = test_metrics();
    let mut key_counter = PerKeyCounter::default();
    let mut progress = fresh_progress(100);
    let progress_path = tmp_progress_path();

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
    .expect("catch-up loop should drain the fake's blocks and stop");

    assert_eq!(
        progress.last_extracted_slot, 102,
        "cursor advances to the fake's final slot"
    );
    let slots: Vec<u64> = sink.calls().iter().map(|(slot, _)| *slot).collect();
    assert_eq!(
        slots,
        vec![101, 102],
        "only slots strictly after last_extracted_slot are consumed"
    );
    let _ = std::fs::remove_file(&progress_path);
}

#[test]
fn epoch_range_and_stride_limits_which_epochs_are_fetched() {
    let blocks = (0..30)
        .map(|epoch: u64| block_at(epoch_start_slot(epoch) + 5))
        .collect();
    let fake = FakeSource {
        blocks,
        ..Default::default()
    };
    let sink = RecordingSink::default();
    let metrics = test_metrics();
    let progress_path = tmp_progress_path();

    let mut progress = fresh_progress(epoch_start_slot(10) - 1);
    solana_extractor::run(
        &fake,
        &sink,
        &metrics,
        "solana",
        &mut progress,
        &progress_path,
        1,
        Some(10),
        Some(20),
        5,
        None,
        &mut PerKeyCounter::default(),
        &ProgressState::new(),
        1,
        None,
        None,
        None,
    )
    .expect("run");

    let fetched_epochs: Vec<u64> = fake
        .calls
        .borrow()
        .iter()
        .map(|(start, _)| slot_to_epoch(*start))
        .collect();
    assert_eq!(
        fetched_epochs,
        vec![10, 15, 20],
        "only epochs on the stride within [min_epoch, max_epoch] are ever fetched"
    );
    let _ = std::fs::remove_file(&progress_path);
}

#[test]
fn omitting_min_and_max_epoch_processes_every_epoch_from_the_start() {
    let blocks = vec![
        block_at(epoch_start_slot(0) + 5),
        block_at(epoch_start_slot(1) + 5),
        block_at(epoch_start_slot(2) + 5),
    ];
    let fake = FakeSource {
        blocks,
        ..Default::default()
    };
    let sink = RecordingSink::default();
    let metrics = test_metrics();
    let mut progress = fresh_progress(0);
    let progress_path = tmp_progress_path();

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
        &mut PerKeyCounter::default(),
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
        vec![
            epoch_start_slot(0) + 5,
            epoch_start_slot(1) + 5,
            epoch_start_slot(2) + 5,
        ],
        "every epoch from the start is processed when no bounds are set"
    );
    let _ = std::fs::remove_file(&progress_path);
}

#[test]
fn max_epoch_is_a_hard_bound_not_a_data_driven_stop() {
    let blocks = (0..30)
        .map(|epoch: u64| block_at(epoch_start_slot(epoch) + 5))
        .collect();
    let fake = FakeSource {
        blocks,
        ..Default::default()
    };
    let sink = RecordingSink::default();
    let metrics = test_metrics();
    let mut progress = fresh_progress(0);
    let progress_path = tmp_progress_path();

    solana_extractor::run(
        &fake,
        &sink,
        &metrics,
        "solana",
        &mut progress,
        &progress_path,
        1,
        None,
        Some(5),
        1,
        None,
        &mut PerKeyCounter::default(),
        &ProgressState::new(),
        1,
        None,
        None,
        None,
    )
    .expect("run");

    let fetched_epochs: Vec<u64> = fake
        .calls
        .borrow()
        .iter()
        .map(|(start, _)| slot_to_epoch(*start))
        .collect();
    assert_eq!(
        fetched_epochs,
        vec![0, 1, 2, 3, 4, 5],
        "max_epoch stops the run even though the fake has data beyond it"
    );
    assert_eq!(sink.calls().len(), 6, "epochs 0..=5 -> six submitted slots");
    let _ = std::fs::remove_file(&progress_path);
}

#[test]
fn max_epoch_bounded_run_survives_an_empty_epoch_mid_range() {
    let blocks = vec![
        block_at(epoch_start_slot(0) + 5),
        block_at(epoch_start_slot(1) + 5),
        block_at(epoch_start_slot(3) + 5),
    ];
    let fake = FakeSource {
        blocks,
        ..Default::default()
    };
    let sink = RecordingSink::default();
    let metrics = test_metrics();
    let mut progress = fresh_progress(0);
    let progress_path = tmp_progress_path();

    solana_extractor::run(
        &fake,
        &sink,
        &metrics,
        "solana",
        &mut progress,
        &progress_path,
        1,
        None,
        Some(3),
        1,
        None,
        &mut PerKeyCounter::default(),
        &ProgressState::new(),
        1,
        None,
        None,
        None,
    )
    .expect("run");

    let fetched_epochs: Vec<u64> = fake
        .calls
        .borrow()
        .iter()
        .map(|(start, _)| slot_to_epoch(*start))
        .collect();
    assert_eq!(
        fetched_epochs,
        vec![0, 1, 2, 3],
        "epoch 2's empty response must not stop a bounded run before epoch 3"
    );
    let slots: Vec<u64> = sink.calls().iter().map(|(slot, _)| *slot).collect();
    assert_eq!(
        slots,
        vec![
            epoch_start_slot(0) + 5,
            epoch_start_slot(1) + 5,
            epoch_start_slot(3) + 5,
        ],
        "epoch 3's data is reached and submitted despite epoch 2's gap"
    );
    let _ = std::fs::remove_file(&progress_path);
}

#[test]
fn epoch_boundaries_are_internally_consistent() {
    assert_eq!(epoch_end_slot(0) + 1, epoch_start_slot(1));
    assert_eq!(epoch_start_slot(1), SLOTS_PER_EPOCH);
}

#[test]
fn max_sigs_per_key_persists_across_separate_run_invocations() {
    use ed25519_dalek::{Signer, SigningKey};
    use rand::rngs::OsRng;
    use solana_message::{legacy::Message, MessageHeader};
    use solana_pubkey::Pubkey;

    fn signed_block(signing_key: &SigningKey, slot: u64) -> RawBlock {
        let signer_pubkey = Pubkey::new_from_array(signing_key.verifying_key().to_bytes());
        let message = Message {
            header: MessageHeader {
                num_required_signatures: 1,
                num_readonly_signed_accounts: 0,
                num_readonly_unsigned_accounts: 0,
            },
            account_keys: vec![signer_pubkey],
            recent_blockhash: solana_hash::Hash::new_from_array([9u8; 32]),
            instructions: vec![],
        };
        let message_bytes = bincode::serialize(&message).expect("serialize legacy message");
        let sig = signing_key.sign(&message_bytes);
        let mut raw = vec![1u8];
        raw.extend_from_slice(&sig.to_bytes());
        raw.extend_from_slice(&message_bytes);
        RawBlock {
            slot,
            raw_txs: vec![raw],
        }
    }

    let signer = SigningKey::generate(&mut OsRng);
    let pubkey = signer.verifying_key().to_bytes();

    let blocks = vec![
        signed_block(&signer, 1),
        signed_block(&signer, 2),
        signed_block(&signer, 3),
        signed_block(&signer, epoch_start_slot(1)),
        signed_block(&signer, epoch_start_slot(1) + 1),
    ];
    let fake = FakeSource {
        blocks,
        ..Default::default()
    };
    let sink = RecordingSink::default();
    let metrics = test_metrics();
    let mut key_counter = PerKeyCounter::default();
    let progress_path = tmp_progress_path();

    let sig_count = |sink: &RecordingSink, pubkey: [u8; 32]| -> usize {
        sink.calls()
            .iter()
            .flat_map(|(_, bundles)| bundles)
            .filter(|b| b.pubkey.as_ref() == pubkey)
            .map(|b| b.signatures.len())
            .sum()
    };

    let mut progress = fresh_progress(0);
    solana_extractor::run(
        &fake,
        &sink,
        &metrics,
        "solana",
        &mut progress,
        &progress_path,
        1,
        None,
        Some(0),
        1,
        Some(3),
        &mut key_counter,
        &ProgressState::new(),
        1,
        None,
        None,
        None,
    )
    .expect("first run");
    assert_eq!(
        sig_count(&sink, pubkey),
        3,
        "capped at 3 within the first pass"
    );

    solana_extractor::run(
        &fake,
        &sink,
        &metrics,
        "solana",
        &mut progress,
        &progress_path,
        1,
        Some(1),
        None,
        1,
        Some(3),
        &mut key_counter,
        &ProgressState::new(),
        1,
        None,
        None,
        None,
    )
    .expect("second run");
    assert_eq!(
        sig_count(&sink, pubkey),
        3,
        "still capped at 3 after a second run() call sharing the same PerKeyCounter"
    );
    let _ = std::fs::remove_file(&progress_path);
}

#[test]
fn server_rejection_halts_the_run_without_advancing_past_the_last_acked_slot() {
    let fake = FakeSource {
        blocks: vec![block_at(1), block_at(2)],
        ..Default::default()
    };
    let sink = RecordingSink::fail_at_slot(2);
    let metrics = test_metrics();
    let mut progress = fresh_progress(0);
    let progress_path = tmp_progress_path();

    let err = solana_extractor::run(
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
        &mut PerKeyCounter::default(),
        &ProgressState::new(),
        1,
        None,
        None,
        None,
    )
    .expect_err("a rejected submit must halt the run");

    assert!(
        err.to_string().to_lowercase().contains("reject"),
        "the error names the rejection: {err}"
    );
    let slots: Vec<u64> = sink.calls().iter().map(|(slot, _)| *slot).collect();
    assert_eq!(
        slots,
        vec![1],
        "only the successfully-acked first slot is recorded"
    );
    assert_eq!(
        progress.last_extracted_slot, 1,
        "cursor stops at the last successfully-acked slot, not the rejected one"
    );

    let on_disk = solana_extractor::progress::load(&progress_path)
        .expect("load")
        .expect("checkpointed after slot 1's successful ack");
    assert_eq!(
        on_disk.last_extracted_slot, 1,
        "progress.json on disk also reflects only the acked slot"
    );
    let _ = std::fs::remove_file(&progress_path);
}

#[test]
fn non_advancing_slot_from_the_source_is_rejected() {
    let fake = FakeSource {
        blocks: vec![block_at(102), block_at(101)],
        ..Default::default()
    };
    let sink = RecordingSink::default();
    let metrics = test_metrics();
    let mut progress = fresh_progress(100);
    let progress_path = tmp_progress_path();

    let err = solana_extractor::run(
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
        &mut PerKeyCounter::default(),
        &ProgressState::new(),
        1,
        None,
        None,
        None,
    )
    .expect_err("a non-advancing slot must halt the run, not be silently ingested");
    assert!(
        matches!(
            err,
            solana_extractor::RunError::UnexpectedSlot { slot: 101, .. }
        ),
        "unexpected error variant: {err}"
    );
    let slots: Vec<u64> = sink.calls().iter().map(|(slot, _)| *slot).collect();
    assert_eq!(
        slots,
        vec![102],
        "only the valid in-order block is submitted before the halt; the cursor never regresses"
    );
    let _ = std::fs::remove_file(&progress_path);
}

#[test]
fn slot_past_the_requested_end_is_rejected() {
    let over_window_slot = epoch_start_slot(1) + 5;
    let fake = FakeSource {
        blocks: vec![block_at(over_window_slot)],
        ignore_window: true,
        ..Default::default()
    };
    let sink = RecordingSink::default();
    let metrics = test_metrics();
    let mut progress = fresh_progress(0);
    let progress_path = tmp_progress_path();

    let err = solana_extractor::run(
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
        &mut PerKeyCounter::default(),
        &ProgressState::new(),
        1,
        None,
        None,
        None,
    )
    .expect_err("a slot past the requested epoch end must halt the run");
    assert!(
        matches!(
            err,
            solana_extractor::RunError::UnexpectedSlot { slot, end, .. }
                if slot == over_window_slot && end == epoch_end_slot(0)
        ),
        "unexpected error variant: {err}"
    );
    assert!(
        sink.calls().is_empty(),
        "nothing is submitted when the very first streamed block is out of window"
    );
    let _ = std::fs::remove_file(&progress_path);
}

#[test]
fn proto3_zero_slot_is_rejected() {
    let fake = FakeSource {
        blocks: vec![block_at(0)],
        ignore_window: true,
        ..Default::default()
    };
    let sink = RecordingSink::default();
    let metrics = test_metrics();
    let mut progress = fresh_progress(0);
    let progress_path = tmp_progress_path();

    let err = solana_extractor::run(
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
        &mut PerKeyCounter::default(),
        &ProgressState::new(),
        1,
        None,
        None,
        None,
    )
    .expect_err("a zero/below-start slot must halt the run, not be indexed into");
    assert!(
        matches!(
            err,
            solana_extractor::RunError::UnexpectedSlot { slot: 0, .. }
        ),
        "unexpected error variant: {err}"
    );
    assert!(
        sink.calls().is_empty(),
        "nothing submitted for a rejected slot"
    );
    let _ = std::fs::remove_file(&progress_path);
}

#[test]
fn run_publishes_window_cursor_and_sig_count_to_progress_state() {
    use ed25519_dalek::{Signer, SigningKey};
    use rand::rngs::OsRng;
    use solana_message::{legacy::Message, MessageHeader};
    use solana_pubkey::Pubkey;

    fn signed_block(signing_key: &SigningKey, slot: u64) -> RawBlock {
        let signer_pubkey = Pubkey::new_from_array(signing_key.verifying_key().to_bytes());
        let message = Message {
            header: MessageHeader {
                num_required_signatures: 1,
                num_readonly_signed_accounts: 0,
                num_readonly_unsigned_accounts: 0,
            },
            account_keys: vec![signer_pubkey],
            recent_blockhash: solana_hash::Hash::new_from_array([9u8; 32]),
            instructions: vec![],
        };
        let message_bytes = bincode::serialize(&message).expect("serialize legacy message");
        let sig = signing_key.sign(&message_bytes);
        let mut raw = vec![1u8];
        raw.extend_from_slice(&sig.to_bytes());
        raw.extend_from_slice(&message_bytes);
        RawBlock {
            slot,
            raw_txs: vec![raw],
        }
    }

    let signer = SigningKey::generate(&mut OsRng);
    let last_slot = epoch_start_slot(5) + 99;
    let fake = FakeSource {
        blocks: vec![
            signed_block(&signer, epoch_start_slot(5)),
            signed_block(&signer, last_slot),
        ],
        ..Default::default()
    };
    let sink = RecordingSink::default();
    let metrics = test_metrics();
    let state = ProgressState::new();
    let progress_path = tmp_progress_path();
    let mut progress = fresh_progress(epoch_start_slot(5) - 1);

    solana_extractor::run(
        &fake,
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

    let snap = state.snapshot().expect("run began an epoch window");
    assert_eq!(snap.label, Epoch(5), "the epoch actually being streamed");
    assert_eq!(
        snap.slots_total, SLOTS_PER_EPOCH,
        "a whole epoch's slot range is the denominator, not the block count"
    );
    assert_eq!(
        snap.cursor, last_slot,
        "cursor tracks the last processed slot"
    );
    assert_eq!(
        snap.slots_done, 100,
        "100 slots into the window -- not 2, the number of blocks that had data"
    );
    assert_eq!(
        snap.sigs, 2,
        "one signature per block, totalled across the pass"
    );
    let _ = std::fs::remove_file(&progress_path);
}

#[test]
fn submits_overlap_under_concurrency_greater_than_one() {
    let blocks: Vec<RawBlock> = (1..=8).map(block_at).collect();
    let fake = FakeSource {
        blocks,
        ..Default::default()
    };
    let sink = ConcurrencyProbeSink::new(std::time::Duration::from_millis(40));
    let metrics = test_metrics();
    let mut progress = fresh_progress(0);
    let progress_path = tmp_progress_path();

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
        &mut PerKeyCounter::default(),
        &ProgressState::new(),
        4,
        None,
        None,
        None,
    )
    .expect("run");

    assert!(
        sink.max_in_flight.load(Ordering::SeqCst) >= 2,
        "expected concurrent submits, but at most {} was ever in flight",
        sink.max_in_flight.load(Ordering::SeqCst)
    );
    assert_eq!(
        progress.last_extracted_slot, 8,
        "every slot is durably submitted and the watermark reaches the last"
    );
    let _ = std::fs::remove_file(&progress_path);
}

fn run_and_collect(
    blocks: Vec<RawBlock>,
    max_sigs_per_key: Option<u64>,
    submit_concurrency: usize,
) -> (std::collections::BTreeMap<u64, Vec<Bundle>>, u64) {
    let sink = RecordingSink::default();
    let mut progress = fresh_progress(0);
    let path = tmp_progress_path();
    solana_extractor::run(
        &FakeSource {
            blocks,
            ..Default::default()
        },
        &sink,
        &test_metrics(),
        "solana",
        &mut progress,
        &path,
        1,
        None,
        None,
        1,
        max_sigs_per_key,
        &mut PerKeyCounter::default(),
        &ProgressState::new(),
        submit_concurrency,
        None,
        None,
        None,
    )
    .expect("run");
    let _ = std::fs::remove_file(&path);
    (submitted_by_slot(&sink), progress.last_extracted_slot)
}

fn total_sigs(map: &std::collections::BTreeMap<u64, Vec<Bundle>>) -> usize {
    map.values()
        .flat_map(|bundles| bundles.iter())
        .map(|b| b.signatures.len())
        .sum()
}

#[test]
fn concurrency_does_not_change_the_submitted_signature_set() {
    let signer = SigningKey::generate(&mut OsRng);
    let blocks = || -> Vec<RawBlock> { (1..=12).map(|s| signed_block(&signer, s)).collect() };

    let (serial, serial_wm) = run_and_collect(blocks(), None, 1);
    let (parallel, parallel_wm) = run_and_collect(blocks(), None, 8);

    assert_eq!(
        serial, parallel,
        "the submitted slot -> bundles set must be identical regardless of submit concurrency"
    );
    assert_eq!(serial_wm, 12);
    assert_eq!(parallel_wm, 12);
}

#[test]
fn the_per_key_cap_admits_the_same_set_regardless_of_concurrency() {
    let signer = SigningKey::generate(&mut OsRng);
    let blocks = || -> Vec<RawBlock> { (1..=12).map(|s| signed_block(&signer, s)).collect() };

    let (serial, _) = run_and_collect(blocks(), Some(5), 1);
    let (parallel, _) = run_and_collect(blocks(), Some(5), 8);

    assert_eq!(
        serial, parallel,
        "the capped slot -> bundles set must be identical regardless of submit concurrency"
    );
    assert_eq!(
        total_sigs(&serial),
        5,
        "the cap engaged: exactly 5 of the 12 slots' signatures are admitted"
    );
}

#[test]
fn a_failed_submit_under_concurrency_pins_the_watermark_before_the_gap() {
    let blocks: Vec<RawBlock> = (1..=8).map(block_at).collect();
    let fake = FakeSource {
        blocks,
        ..Default::default()
    };
    let sink = RecordingSink::fail_at_slot(5);
    let metrics = test_metrics();
    let mut progress = fresh_progress(0);
    let progress_path = tmp_progress_path();

    let err = solana_extractor::run(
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
        &mut PerKeyCounter::default(),
        &ProgressState::new(),
        4,
        None,
        None,
        None,
    )
    .expect_err("a rejected submit must halt the run under concurrency");

    assert!(
        err.to_string().to_lowercase().contains("reject"),
        "the error names the rejection: {err}"
    );
    assert_eq!(
        progress.last_extracted_slot, 4,
        "the watermark stops at the last contiguously-acked slot before the failed one"
    );
    let recorded: Vec<u64> = sink.calls().iter().map(|(slot, _)| *slot).collect();
    assert!(
        recorded.contains(&4),
        "slots before the failure are submitted: {recorded:?}"
    );
    assert!(
        !recorded.contains(&5),
        "the rejected slot is never recorded: {recorded:?}"
    );

    let on_disk = solana_extractor::progress::load(&progress_path)
        .expect("load")
        .expect("checkpointed");
    assert_eq!(
        on_disk.last_extracted_slot, 4,
        "the on-disk resume anchor also stops before the gap, so resume re-walks from 5"
    );
    let _ = std::fs::remove_file(&progress_path);
}
