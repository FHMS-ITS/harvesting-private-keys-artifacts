pub mod message;
pub mod metrics;
pub mod precompile;
pub mod progress;
pub mod sampling;
pub mod source;

pub use extractor_common::{bundle, eddsa, heartbeat, submit_sink, watermark};

use std::collections::HashMap;

use biased_nonces_schemas::biased_nonces::v1::Bundle;
use bundle::ExtractedSig;
use submit_sink::SubmitSink;

#[derive(Debug, thiserror::Error)]
pub enum ProcessSlotError {
    #[error("slot {slot}: decode transaction {tx_index}: {source}")]
    Message {
        slot: u64,
        tx_index: usize,
        #[source]
        source: message::MessageError,
    },
    #[error(
        "slot {slot}: transaction {tx_index} signer {signer_index}: signature does not verify \
         against the declared account key — parser or message-boundary bug, not untrusted data"
    )]
    VerifyMismatch {
        slot: u64,
        tx_index: usize,
        signer_index: usize,
    },
    #[error(
        "slot {slot}: transaction {tx_index}: zero signatures present — every valid Solana \
         transaction has at least the fee payer's, so there's no signature to use as this \
         transaction's traceability identifier"
    )]
    NoSignatures { slot: u64, tx_index: usize },
}

fn extract_if_verified(
    r_enc: [u8; 32],
    a_enc: [u8; 32],
    s_native: [u8; 32],
    message: &[u8],
    metadata: HashMap<String, String>,
) -> Option<ExtractedSig> {
    if !eddsa::verify(&r_enc, &a_enc, &s_native, message) {
        return None;
    }
    let e = eddsa::challenge(&r_enc, &a_enc, message);
    let s_scalar = eddsa::scalar_from_canonical_bytes(s_native)
        .expect("verify() above already accepted s as a canonical scalar");
    let mut metadata = metadata;
    metadata.insert("m".to_string(), hex::encode(message));
    Some(ExtractedSig {
        pubkey: a_enc,
        r_enc,
        s_be: eddsa::scalar_to_be_bytes(&s_scalar),
        challenge_be: eddsa::scalar_to_be_bytes(&e),
        nonce_hash_be: eddsa::scalar_to_be_bytes(&eddsa::dropped_prefix_nonce(message)),
        metadata,
    })
}

pub fn extract_slot(
    source: &str,
    slot: u64,
    raw_txs: &[Vec<u8>],
    metrics: &metrics::Metrics,
    max_sigs_per_key: Option<u64>,
    key_counter: &mut sampling::PerKeyCounter,
) -> Result<Vec<Bundle>, ProcessSlotError> {
    let mut extracted = Vec::new();

    for (tx_index, raw) in raw_txs.iter().enumerate() {
        let split =
            message::split_transaction(raw).map_err(|source| ProcessSlotError::Message {
                slot,
                tx_index,
                source,
            })?;

        let tx_sig = split
            .signatures
            .first()
            .ok_or(ProcessSlotError::NoSignatures { slot, tx_index })?;
        let tx_sig_hex = hex::encode(tx_sig.as_array());
        let base_metadata = || {
            HashMap::from([
                ("t".to_string(), tx_sig_hex.clone()),
                ("s".to_string(), slot.to_string()),
            ])
        };

        let vote_program_id = solana_sdk_ids::vote::id();
        let vote_program_index = split
            .message
            .static_account_keys()
            .iter()
            .position(|key| *key == vote_program_id);
        let is_vote_tx = vote_program_index.is_some_and(|vote_index| {
            split
                .message
                .instructions()
                .iter()
                .any(|instruction| instruction.program_id_index as usize == vote_index)
        });

        let signer_count = split.message.header().num_required_signatures as usize;
        for signer_index in 0..signer_count {
            let a_enc: [u8; 32] = split.message.static_account_keys()[signer_index].to_bytes();
            let sig_bytes = split.signatures[signer_index].as_array();
            let r_enc: [u8; 32] = sig_bytes[..32].try_into().expect("R_enc is 32 bytes");
            let s_native: [u8; 32] = sig_bytes[32..].try_into().expect("s is 32 bytes");

            let mut metadata = base_metadata();
            if is_vote_tx {
                metadata.insert("k".to_string(), "v".to_string());
            }

            match extract_if_verified(r_enc, a_enc, s_native, split.message_bytes, metadata) {
                Some(sig) => extracted.push(sig),
                None => {
                    return Err(ProcessSlotError::VerifyMismatch {
                        slot,
                        tx_index,
                        signer_index,
                    })
                }
            }
        }

        let ed25519_program_id = solana_sdk_ids::ed25519_program::id();
        let ed25519_program_index = split
            .message
            .static_account_keys()
            .iter()
            .position(|key| *key == ed25519_program_id);
        let extraction =
            precompile::extract_entries(split.message.instructions(), ed25519_program_index);
        for invalid in &extraction.invalid {
            metrics.precompile_invalid_total.inc();
            tracing::debug!(
                slot,
                tx_index,
                instruction_index = invalid.instruction_index,
                error = %invalid.error,
                "skipping failed ed25519 precompile (SIMD-0159)"
            );
        }
        for entry in extraction.entries {
            let mut metadata = base_metadata();
            metadata.insert("k".to_string(), "p".to_string());
            metadata.insert("i".to_string(), entry.instruction_index.to_string());
            match extract_if_verified(
                entry.r_enc,
                entry.pubkey,
                entry.s_native,
                &entry.message,
                metadata,
            ) {
                Some(sig) => extracted.push(sig),
                None => metrics.precompile_verify_failed_total.inc(),
            }
        }
    }

    Ok(bundle::group_into_bundles(
        source,
        extracted,
        max_sigs_per_key,
        key_counter,
    ))
}

pub fn slot_signature_count(bundles: &[Bundle]) -> u64 {
    bundles.iter().map(|b| b.signatures.len() as u64).sum()
}

#[derive(Debug, thiserror::Error)]
pub enum RunError {
    #[error(transparent)]
    Source(#[from] source::SourceError),
    #[error(transparent)]
    ProcessSlot(#[from] ProcessSlotError),
    #[error(transparent)]
    Progress(#[from] progress::ProgressError),
    #[error("slot {slot}: submit: {message}")]
    Submit { slot: u64, message: String },
    #[error(
        "block stream returned slot {slot}, outside the requested window [{start}, {end}] \
         or not advancing past the last processed slot {cursor} — the source handed back a \
         block this pass never asked for (a misconfigured epoch/CAR, an end_slot-ignoring \
         server, or a proto3-zero slot); refusing to tag signatures or advance the resume \
         cursor with an untrusted slot number"
    )]
    UnexpectedSlot {
        slot: u64,
        start: u64,
        end: u64,
        cursor: u64,
    },
    #[error(transparent)]
    SharedPot(#[from] extractor_ratelimit::shared::StoreError),
}

#[allow(clippy::too_many_arguments)]
pub fn run(
    source: &dyn source::OldFaithfulSource,
    sink: &dyn SubmitSink,
    metrics: &metrics::Metrics,
    source_name: &str,
    progress: &mut progress::Progress,
    progress_path: &std::path::Path,
    checkpoint_every: u64,
    min_epoch: Option<u64>,
    max_epoch: Option<u64>,
    stride: u64,
    max_sigs_per_key: Option<u64>,
    key_counter: &mut sampling::PerKeyCounter,
    progress_state: &heartbeat::ProgressState<heartbeat::Epoch>,
    submit_concurrency: usize,
    max_sigs_per_sec: Option<f64>,
    max_bundles_per_sec: Option<f64>,
    shared_pot: Option<&extractor_ratelimit::shared::SharedPotConfig>,
) -> Result<(), RunError> {
    let base = progress.last_extracted_slot;
    let tracker = std::sync::Mutex::new(watermark::WatermarkTracker::new(base, ()));
    let first_error: std::sync::Mutex<Option<RunError>> = std::sync::Mutex::new(None);
    let (tx, rx) = std::sync::mpsc::sync_channel::<(usize, u64, Vec<Bundle>)>(0);
    let rx = std::sync::Mutex::new(rx);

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
                        let advance = tracker
                            .lock()
                            .expect("tracker mutex never poisoned: ack cannot panic")
                            .ack(seq);
                        if let Some(adv) = advance {
                            progress_state.record_slot(adv.watermark, adv.newly_confirmed_sigs);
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
        let mut epoch = sampling::slot_to_epoch(cursor + 1);
        let mut last_saved = base;
        let mut pacer = max_sigs_per_sec.map(extractor_ratelimit::Pacer::new);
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
            loop {
                if max_epoch.is_some_and(|max| epoch > max) {
                    break;
                }
                if !sampling::should_process_epoch(epoch, min_epoch, max_epoch, stride) {
                    cursor = sampling::epoch_end_slot(epoch);
                    epoch += 1;
                    continue;
                }

                let start = (cursor + 1).max(sampling::epoch_start_slot(epoch));
                let end = sampling::epoch_end_slot(epoch);
                progress_state.begin_window_at(heartbeat::Epoch(epoch), start, end);
                let blocks = source.stream_blocks(start, Some(end))?;

                let mut saw_any = false;
                for block in blocks {
                    if first_error.lock().expect("first_error mutex").is_some() {
                        return Ok(());
                    }
                    let block = block?;
                    if block.slot < start || block.slot > end || block.slot <= cursor {
                        return Err(RunError::UnexpectedSlot {
                            slot: block.slot,
                            start,
                            end,
                            cursor,
                        });
                    }
                    let bundles = extract_slot(
                        source_name,
                        block.slot,
                        &block.raw_txs,
                        metrics,
                        max_sigs_per_key,
                        key_counter,
                    )?;
                    let sig_count = slot_signature_count(&bundles);
                    cursor = block.slot;
                    saw_any = true;

                    if let Some(p) = pacer.as_mut() {
                        p.pace(sig_count);
                    }

                    let n_bundles = bundles.len() as u64;
                    if n_bundles > 0 {
                        if let Some(p) = bundle_pacer.as_mut() {
                            p.pace(n_bundles);
                        }
                        if let Some(sp) = shared_pacer.as_mut() {
                            sp.charge(n_bundles)?;
                        }
                    }

                    let seq =
                        tracker
                            .lock()
                            .expect("tracker mutex")
                            .enqueue(block.slot, (), sig_count);
                    tx.send((seq, block.slot, bundles))
                        .expect("submit worker threads outlive the send: rx is only dropped after this scope");

                    let wm = tracker.lock().expect("tracker mutex").watermark();
                    if wm >= last_saved.saturating_add(checkpoint_every) {
                        progress.last_extracted_slot = wm;
                        progress::save(progress_path, progress)?;
                        last_saved = wm;
                    }
                }

                if !saw_any && max_epoch.is_none() {
                    break;
                }
                epoch += 1;
            }
            Ok(())
        })();

        drop(tx);
        loop_result
    });

    progress.last_extracted_slot = tracker
        .lock()
        .expect("tracker mutex never poisoned")
        .watermark();
    progress::save(progress_path, progress)?;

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
mod meta_tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};
    use rand::rngs::OsRng;

    #[test]
    fn extract_if_verified_stamps_message_hex() {
        let sk = SigningKey::generate(&mut OsRng);
        let a_enc = sk.verifying_key().to_bytes();
        let message = b"solana m-persistence vector".to_vec();
        let sig = sk.sign(&message).to_bytes();
        let r_enc: [u8; 32] = sig[..32].try_into().unwrap();
        let s_native: [u8; 32] = sig[32..].try_into().unwrap();
        let extracted = extract_if_verified(r_enc, a_enc, s_native, &message, HashMap::new())
            .expect("a real ed25519 signature must verify");
        assert_eq!(extracted.metadata.get("m"), Some(&hex::encode(&message)));
    }
}
