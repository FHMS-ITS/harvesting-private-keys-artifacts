pub mod block;
pub mod byron;
pub mod cbor;
pub mod kes;
pub mod metrics;
pub mod progress;
pub mod source;

use biased_nonces_schemas::biased_nonces::v1::Bundle;
use block::{slot_signature_count, ExtractError};
use extractor_common::submit_sink::SubmitSink;
use source::{BlockSource, RawBlock};

#[derive(Debug, thiserror::Error)]
pub enum RunError {
    #[error(transparent)]
    Source(#[from] source::SourceError),
    #[error(transparent)]
    Extract(#[from] ExtractError),
    #[error(transparent)]
    Progress(#[from] progress::ProgressError),
    #[error("slot {slot}: submit: {message}")]
    Submit { slot: u64, message: String },
    #[error(
        "block stream returned slot {slot}, BEHIND the last fetched slot {cursor} — Cardano slots \
         are non-decreasing along the chain (they may repeat across a Byron epoch boundary, but \
         never go backward), so a backward slot is a stream-contract violation; refusing to tag \
         signatures or corrupt the resume cursor with it"
    )]
    NonMonotonicSlot { slot: u64, cursor: u64 },
    #[error(transparent)]
    SharedPot(#[from] extractor_ratelimit::shared::StoreError),
}

#[allow(clippy::too_many_arguments)]
pub fn run(
    source: &dyn BlockSource,
    mut extract: impl FnMut(&RawBlock) -> Result<Vec<Bundle>, ExtractError>,
    sink: &dyn SubmitSink,
    progress: &mut progress::Progress,
    progress_path: &std::path::Path,
    checkpoint_every: u64,
    progress_state: &extractor_common::heartbeat::ProgressState,
    submit_concurrency: usize,
    metrics: &crate::metrics::Metrics,
    max_bundles_per_sec: Option<f64>,
    shared_pot: Option<&extractor_ratelimit::shared::SharedPotConfig>,
) -> Result<(), RunError> {
    let candidates = progress.resume_candidates()?;
    let stream = source.stream_blocks(&candidates)?;

    let (base, base_hash): (u64, Vec<u8>) = match &stream.resume_point {
        Some((slot, hash)) => (*slot, hash.clone()),
        None => (0, Vec::new()),
    };

    let tracker = std::sync::Mutex::new(
        extractor_common::watermark::WatermarkTracker::<Vec<u8>>::new(base, base_hash),
    );
    let first_error: std::sync::Mutex<Option<RunError>> = std::sync::Mutex::new(None);
    let (tx, rx) = std::sync::mpsc::sync_channel::<(usize, u64, Vec<Bundle>)>(0);
    let rx = std::sync::Mutex::new(rx);

    progress_state.begin_window(base + 1, stream.tip_slot.unwrap_or(base + 1).max(base + 1));
    if let Some(tip) = stream.tip_slot {
        metrics.progress.chain_tip_height.set(tip as i64);
    }
    metrics.progress.processed_height.set(base as i64);

    let fetch_result = std::thread::scope(|scope| -> Result<(), RunError> {
        for _ in 0..submit_concurrency {
            scope.spawn(|| loop {
                let work = {
                    let guard = rx
                        .lock()
                        .expect("rx mutex never poisoned: recv cannot panic");
                    guard.recv()
                };
                let (seq, slot, bundles) = match work {
                    Ok(w) => w,
                    Err(_) => break,
                };
                match sink.submit_slot(slot, &bundles) {
                    Ok(()) => {
                        metrics.bundles_submitted_total.inc_by(bundles.len() as u64);
                        let advance = tracker
                            .lock()
                            .expect("tracker mutex never poisoned: ack cannot panic")
                            .ack(seq);
                        if let Some(adv) = advance {
                            progress_state.record_slot(adv.watermark, adv.newly_confirmed_sigs);
                            metrics.progress.processed_height.set(adv.watermark as i64);
                        }
                    }
                    Err(message) => {
                        let mut fe = first_error
                            .lock()
                            .expect("first_error mutex never poisoned");
                        if fe.is_none() {
                            *fe = Some(RunError::Submit { slot, message });
                        }
                    }
                }
            });
        }

        let mut cursor = base;
        let mut last_saved = base;
        let mut bundle_pacer = max_bundles_per_sec.map(extractor_ratelimit::Pacer::new);
        let mut shared_pacer = match shared_pot {
            Some(cfg) => Some(extractor_ratelimit::shared::SharedPacer::new(
                extractor_ratelimit::shared::RedisStore::new(&cfg.url)?,
                extractor_ratelimit::shared::RealTimer::new(),
                cfg.fail_mode,
                metrics.shared_pot_sink(),
            )),
            None => None,
        };

        let loop_result = (|| -> Result<(), RunError> {
            for block in stream.blocks {
                if first_error.lock().expect("first_error mutex").is_some() {
                    return Ok(());
                }
                let block = block?;
                if block.slot < cursor {
                    return Err(RunError::NonMonotonicSlot {
                        slot: block.slot,
                        cursor,
                    });
                }
                let bundles = extract(&block)?;
                let sig_count = slot_signature_count(&bundles);
                cursor = block.slot;

                let n = bundles.len() as u64;
                if n > 0 {
                    if let Some(p) = bundle_pacer.as_mut() {
                        p.pace(n);
                    }
                    if let Some(sp) = shared_pacer.as_mut() {
                        sp.charge(n)?;
                    }
                }

                let seq = tracker.lock().expect("tracker mutex").enqueue(
                    block.slot,
                    block.hash.clone(),
                    sig_count,
                );
                tx.send((seq, block.slot, bundles))
                    .expect("submit workers outlive the send: rx is only dropped after this scope");

                let (wm, wm_hash) = tracker.lock().expect("tracker mutex").watermark_point();
                if wm >= last_saved.saturating_add(checkpoint_every) {
                    progress.record_checkpoint(wm, hex::encode(&wm_hash));
                    progress::save(progress_path, progress)?;
                    last_saved = wm;
                }
            }
            Ok(())
        })();

        drop(tx);
        loop_result
    });

    let (wm, wm_hash) = tracker
        .lock()
        .expect("tracker mutex never poisoned")
        .watermark_point();
    progress.record_checkpoint(wm, hex::encode(&wm_hash));
    progress::save(progress_path, progress)?;
    metrics.progress.processed_height.set(wm as i64);

    fetch_result?;
    if let Some(err) = first_error
        .lock()
        .expect("first_error mutex never poisoned")
        .take()
    {
        return Err(err);
    }
    Ok(())
}

#[cfg(test)]
mod run_tests {
    use super::*;
    use biased_nonces_schemas::biased_nonces::v1::Signature;
    use extractor_common::heartbeat::ProgressState;
    use extractor_common::submit_sink::RecordingSink;
    use progress::Progress;
    use source::FakeSource;
    use std::collections::HashMap;

    fn tmp_progress_path() -> std::path::PathBuf {
        use std::sync::atomic::{AtomicU64, Ordering};
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let n = COUNTER.fetch_add(1, Ordering::SeqCst);
        let mut p = std::env::temp_dir();
        p.push(format!(
            "cardano-extractor-run-{}-{}.json",
            std::process::id(),
            n
        ));
        p
    }

    fn raw(slot: u64) -> RawBlock {
        RawBlock {
            slot,
            hash: vec![slot as u8; 32],
            bytes: Vec::new(),
        }
    }

    fn raw_h(slot: u64, tag: u8) -> RawBlock {
        let mut hash = vec![slot as u8; 32];
        hash[0] = tag;
        RawBlock {
            slot,
            hash,
            bytes: Vec::new(),
        }
    }

    fn fake_bundle(slot: u64, n_sigs: usize) -> Bundle {
        Bundle {
            pubkey: vec![slot as u8; 32].into(),
            curve: 8,
            algo: 3,
            source: "cardano".to_string(),
            pubkey_metadata: HashMap::new(),
            signatures: (0..n_sigs)
                .map(|i| Signature {
                    msg_hash: vec![i as u8; 32].into(),
                    r: vec![1u8; 32].into(),
                    s: vec![2u8; 32].into(),
                    metadata: HashMap::new(),
                    eddsa_nonce_hash: vec![3u8; 32].into(),
                })
                .collect(),
        }
    }

    fn extract_one(rb: &RawBlock) -> Result<Vec<Bundle>, ExtractError> {
        Ok(vec![fake_bundle(rb.slot, 2)])
    }

    fn test_metrics() -> metrics::Metrics {
        metrics::Metrics::new(&prometheus::Registry::new()).expect("register test metrics")
    }

    #[test]
    fn submits_every_block_and_anchors_slot_and_hash() {
        let source = FakeSource {
            blocks: vec![raw(10), raw(20), raw(30)],
            calls: Default::default(),
        };
        let sink = RecordingSink::default();
        let mut progress = Progress::fresh();
        let path = tmp_progress_path();
        let state = ProgressState::new();

        run(
            &source,
            extract_one,
            &sink,
            &mut progress,
            &path,
            1,
            &state,
            4,
            &test_metrics(),
            None,
            None,
        )
        .unwrap();

        let mut slots: Vec<u64> = sink.calls().iter().map(|(s, _)| *s).collect();
        slots.sort_unstable();
        assert_eq!(slots, vec![10, 20, 30]);
        assert_eq!(progress.last_extracted_slot, 30);
        assert_eq!(progress.last_extracted_hash, hex::encode(vec![30u8; 32]));
        assert_eq!(
            source.calls.borrow().as_slice(),
            &[Vec::<(u64, Vec<u8>)>::new()]
        );
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn submit_failure_is_fatal_and_pins_the_watermark() {
        let source = FakeSource {
            blocks: vec![raw(10), raw(20), raw(30)],
            calls: Default::default(),
        };
        let sink = RecordingSink::fail_at_slot(20);
        let mut progress = Progress::fresh();
        let path = tmp_progress_path();
        let state = ProgressState::new();

        let err = run(
            &source,
            extract_one,
            &sink,
            &mut progress,
            &path,
            1,
            &state,
            4,
            &test_metrics(),
            None,
            None,
        )
        .expect_err("a submit failure must be fatal");
        match err {
            RunError::Submit { slot, .. } => assert_eq!(slot, 20),
            other => panic!("wrong error: {other:?}"),
        }
        assert_eq!(
            progress.last_extracted_slot, 10,
            "watermark pins at the contiguous prefix before the failed slot"
        );
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn non_monotonic_slot_halts() {
        let source = FakeSource {
            blocks: vec![raw(20), raw(10)],
            calls: Default::default(),
        };
        let sink = RecordingSink::default();
        let mut progress = Progress::fresh();
        let path = tmp_progress_path();
        let state = ProgressState::new();

        let err = run(
            &source,
            extract_one,
            &sink,
            &mut progress,
            &path,
            1,
            &state,
            1,
            &test_metrics(),
            None,
            None,
        )
        .expect_err("out-of-order slot must halt");
        assert!(matches!(
            err,
            RunError::NonMonotonicSlot {
                slot: 10,
                cursor: 20
            }
        ));
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn resumes_from_the_supplied_point() {
        let source = FakeSource {
            blocks: vec![raw(50), raw(60)],
            calls: Default::default(),
        };
        let sink = RecordingSink::default();
        let mut progress = Progress::fresh();
        progress.last_extracted_slot = 5;
        progress.last_extracted_hash = hex::encode(vec![9u8; 32]);
        let path = tmp_progress_path();
        let state = ProgressState::new();

        run(
            &source,
            extract_one,
            &sink,
            &mut progress,
            &path,
            1,
            &state,
            2,
            &test_metrics(),
            None,
            None,
        )
        .unwrap();

        assert_eq!(
            source.calls.borrow().as_slice(),
            &[vec![(5u64, vec![9u8; 32])]]
        );
        assert_eq!(progress.last_extracted_slot, 60);
        assert_eq!(progress.last_extracted_hash, hex::encode(vec![60u8; 32]));
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn reorg_fallback_resumes_from_the_resolved_older_anchor() {
        type RecordedLadders = std::cell::RefCell<Vec<Vec<(u64, Vec<u8>)>>>;
        struct ReorgSource {
            resolved: (u64, Vec<u8>),
            blocks: Vec<RawBlock>,
            seen: RecordedLadders,
        }
        impl BlockSource for ReorgSource {
            fn stream_blocks(
                &self,
                candidates: &[(u64, Vec<u8>)],
            ) -> Result<source::BlockStream<'_>, source::SourceError> {
                self.seen.borrow_mut().push(candidates.to_vec());
                Ok(source::BlockStream {
                    tip_slot: self.blocks.last().map(|b| b.slot),
                    resume_point: Some(self.resolved.clone()),
                    blocks: Box::new(self.blocks.clone().into_iter().map(Ok)),
                })
            }
        }

        let mut progress = Progress::fresh();
        progress.record_checkpoint(80, hex::encode(vec![80u8; 32]));
        progress.record_checkpoint(100, hex::encode(vec![100u8; 32]));

        let source = ReorgSource {
            resolved: (80, vec![80u8; 32]),
            blocks: vec![raw(90), raw(110)],
            seen: Default::default(),
        };
        let sink = RecordingSink::default();
        let path = tmp_progress_path();
        let state = ProgressState::new();

        run(
            &source,
            extract_one,
            &sink,
            &mut progress,
            &path,
            1,
            &state,
            2,
            &test_metrics(),
            None,
            None,
        )
        .unwrap();

        assert_eq!(
            source.seen.borrow().as_slice(),
            &[vec![(100u64, vec![100u8; 32]), (80u64, vec![80u8; 32])]]
        );
        let mut slots: Vec<u64> = sink.calls().iter().map(|(s, _)| *s).collect();
        slots.sort_unstable();
        assert_eq!(slots, vec![90, 110]);
        assert_eq!(progress.last_extracted_slot, 110);
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn starts_from_origin_including_the_slot_zero_genesis_block() {
        let source = FakeSource {
            blocks: vec![raw(0), raw(1)],
            calls: Default::default(),
        };
        let sink = RecordingSink::default();
        let mut progress = Progress::fresh();
        let path = tmp_progress_path();
        let state = ProgressState::new();

        run(
            &source,
            extract_one,
            &sink,
            &mut progress,
            &path,
            1,
            &state,
            2,
            &test_metrics(),
            None,
            None,
        )
        .expect("the slot-0 genesis block must not be rejected as non-monotonic");

        let mut slots: Vec<u64> = sink.calls().iter().map(|(s, _)| *s).collect();
        slots.sort_unstable();
        assert_eq!(slots, vec![0, 1]);
        assert_eq!(progress.last_extracted_slot, 1);
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn allows_repeated_slot_across_a_byron_epoch_boundary() {
        let source = FakeSource {
            blocks: vec![raw_h(21600, 0xEB), raw_h(21600, 0xF1), raw(21601)],
            calls: Default::default(),
        };
        let sink = RecordingSink::default();
        let mut progress = Progress::fresh();
        let path = tmp_progress_path();
        let state = ProgressState::new();

        run(
            &source,
            extract_one,
            &sink,
            &mut progress,
            &path,
            1,
            &state,
            3,
            &test_metrics(),
            None,
            None,
        )
        .expect("a repeated slot must not be rejected");

        assert_eq!(sink.calls().len(), 3, "all three blocks submitted");
        assert_eq!(progress.last_extracted_slot, 21601);
        assert_eq!(
            progress.last_extracted_hash,
            hex::encode(raw(21601).hash),
            "resume anchors at the last block's own hash"
        );
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn counts_submitted_bundles_as_keys() {
        let source = FakeSource {
            blocks: vec![raw(10), raw(20)],
            calls: Default::default(),
        };
        let sink = RecordingSink::default();
        let mut progress = Progress::fresh();
        let path = tmp_progress_path();
        let state = ProgressState::new();
        let metrics = test_metrics();

        let extract = |rb: &RawBlock| {
            if rb.slot == 10 {
                let mut second = fake_bundle(rb.slot, 2);
                second.pubkey = vec![0xAB; 32].into();
                Ok(vec![fake_bundle(rb.slot, 1), second])
            } else {
                Ok(vec![fake_bundle(rb.slot, 1)])
            }
        };

        run(
            &source,
            extract,
            &sink,
            &mut progress,
            &path,
            1,
            &state,
            2,
            &metrics,
            None,
            None,
        )
        .unwrap();

        assert_eq!(
            metrics.bundles_submitted_total.get(),
            3,
            "2 bundles from slot 10 + 1 from slot 20 = 3 submitted keys \
             (signatures total 4, blocks 2 — the counter must track bundles, not either)"
        );
        let _ = std::fs::remove_file(&path);
    }
}
