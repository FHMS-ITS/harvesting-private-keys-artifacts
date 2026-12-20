use std::collections::{HashMap, HashSet};
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use anyhow::{anyhow, Context, Result};
use bitcoin::{Block, BlockHash, OutPoint, Transaction, TxOut, Txid};
use rayon::prelude::*;
use secp256k1::Secp256k1;
use tracing::{info, warn};

use crate::block_source::BlockSource;
use crate::chain::ChainParams;
use crate::checkpoint;
use crate::orchestrator::extract_block_with_extras;
use crate::orphan_sink::OrphanSink;
use crate::progress::{self, Progress};
use crate::submit_sink::SubmitSink;
use crate::tripwire::ZeroVerifiedTripwire;
use crate::utxo::UtxoSet;
use extractor_common::reorg::RingBuffer;

#[derive(Debug, Clone)]
pub struct LoopConfig {
    pub start_height: u32,
    pub end_height: Option<u32>,
    pub batch_size: usize,
    pub checkpoint_every: u32,
    pub poll_interval: Duration,
    pub submit_deadline: Duration,
}

#[derive(Debug, Eq, PartialEq)]
pub enum CycleOutcome {
    AdvancedTo(u32),
    AtTip,
}

struct LoopState<'a> {
    utxo: &'a UtxoSet,
    orphan_sink: &'a mut OrphanSink,
    metrics: &'a crate::metrics::Metrics,
    last_completed: u32,
    last_checkpointed: u32,
    next_checkpoint: u32,
    tripwire: ZeroVerifiedTripwire,
    reorg_buffer: RingBuffer<u32, BlockHash>,
    total_sigs: u64,
    total_prevout_fetches: u64,
}

#[allow(clippy::too_many_arguments)]
pub fn run_loop(
    source: &dyn BlockSource,
    sink: &mut dyn SubmitSink,
    utxo: &UtxoSet,
    orphan_sink: &mut OrphanSink,
    chain: &ChainParams,
    checkpoint_path: &Path,
    progress_path: &Path,
    config: &LoopConfig,
    reorg_buffer: RingBuffer<u32, BlockHash>,
    shutdown: &AtomicBool,
    metrics: &crate::metrics::Metrics,
) -> Result<()> {
    let secp: Secp256k1<secp256k1::All> = Secp256k1::new();
    let initial = config.start_height.saturating_sub(1);
    let mut state = LoopState {
        utxo,
        orphan_sink,
        metrics,
        last_completed: initial,
        last_checkpointed: initial,
        next_checkpoint: ((config.start_height / config.checkpoint_every) + 1)
            * config.checkpoint_every,
        tripwire: ZeroVerifiedTripwire::new(),
        reorg_buffer,
        total_sigs: 0,
        total_prevout_fetches: 0,
    };

    loop {
        if shutdown.load(Ordering::SeqCst) {
            info!("shutdown requested — flushing progress and exiting");
            finalize(&mut state, sink, checkpoint_path, progress_path)?;
            return Ok(());
        }

        let outcome = run_one_cycle(
            source,
            sink,
            &secp,
            chain,
            &mut state,
            checkpoint_path,
            progress_path,
            config,
            shutdown,
        )?;

        match outcome {
            CycleOutcome::AdvancedTo(height) => {
                if let Some(end) = config.end_height {
                    if height >= end {
                        info!(
                            last_completed = height,
                            "reached end_height — flushing and exiting"
                        );
                        finalize(&mut state, sink, checkpoint_path, progress_path)?;
                        return Ok(());
                    }
                }
            }
            CycleOutcome::AtTip => {
                if interruptible_sleep(config.poll_interval, shutdown) {
                    info!("shutdown requested during at-tip sleep — flushing and exiting");
                    finalize(&mut state, sink, checkpoint_path, progress_path)?;
                    return Ok(());
                }
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn run_one_cycle(
    source: &dyn BlockSource,
    sink: &mut dyn SubmitSink,
    secp: &Secp256k1<secp256k1::All>,
    chain: &ChainParams,
    state: &mut LoopState,
    checkpoint_path: &Path,
    progress_path: &Path,
    config: &LoopConfig,
    shutdown: &AtomicBool,
) -> Result<CycleOutcome> {
    let tip = source.tip_height().context("read chain tip")?;
    state.metrics.progress.chain_tip_height.set(i64::from(tip));
    state
        .metrics
        .progress
        .processed_height
        .set(i64::from(state.last_completed));

    sink.flush().context("drain submit pool at cycle start")?;

    reorg_sweep(source, state, tip)?;

    let start = state.last_completed + 1;
    let stop = match config.end_height {
        Some(end) => tip.min(end),
        None => tip,
    };
    if start > stop {
        return Ok(CycleOutcome::AtTip);
    }

    let canonical_list = source
        .block_hashes(start..=stop)
        .with_context(|| format!("canonical hashes {start}..={stop}"))?;

    for chunk in canonical_list.chunks(config.batch_size) {
        if shutdown.load(Ordering::SeqCst) {
            return Ok(CycleOutcome::AdvancedTo(state.last_completed));
        }

        let chunk_start = state.last_completed + 1;
        let blocks: Vec<Block> = chunk
            .par_iter()
            .map(|h| source.fetch_block(h))
            .collect::<Result<Vec<_>>>()
            .with_context(|| format!("fetching blocks from {chunk_start}"))?;

        for (i, block) in blocks.iter().enumerate() {
            let height = chunk_start + i as u32;
            process_one_block(
                source,
                sink,
                secp,
                chain,
                state,
                checkpoint_path,
                progress_path,
                config,
                block,
                height,
            )?;
            state
                .metrics
                .progress
                .processed_height
                .set(i64::from(height));
        }
    }

    Ok(CycleOutcome::AdvancedTo(state.last_completed))
}

fn reorg_sweep(source: &dyn BlockSource, state: &mut LoopState, tip: u32) -> Result<()> {
    if state.reorg_buffer.is_empty() {
        return Ok(());
    }
    let lo = state
        .reorg_buffer
        .lowest()
        .expect("ring buffer non-empty checked directly above");
    let hi = state
        .reorg_buffer
        .highest()
        .expect("ring buffer non-empty checked directly above");
    let upper = hi.min(tip);

    let mut fresh: Vec<(u32, BlockHash)> = Vec::new();
    if lo <= upper {
        let hashes = source
            .block_hashes(lo..=upper)
            .with_context(|| format!("reorg-check canonical hashes {lo}..={upper}"))?;
        for (i, hash) in hashes.into_iter().enumerate() {
            fresh.push((lo + i as u32, hash));
        }
    }

    if let Some(divergent) = state.reorg_buffer.find_divergence(&fresh) {
        warn!(
            divergent_height = divergent,
            buffered_tip = hi,
            "bitcoin reorg detected — re-extracting canonical replacement from divergent height",
        );
        state
            .metrics
            .reorg_events_total
            .with_label_values(&[extractor_common::metrics::depth_bucket(u64::from(
                hi - divergent + 1,
            ))])
            .inc();
        state
            .reorg_buffer
            .rewrite_from(divergent, &[])
            .map_err(|e| anyhow!("reorg rewrite_from({divergent}): {e}"))?;
        state.last_completed = divergent.saturating_sub(1);
        state.next_checkpoint = divergent;
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn process_one_block(
    source: &dyn BlockSource,
    sink: &mut dyn SubmitSink,
    secp: &Secp256k1<secp256k1::All>,
    chain: &ChainParams,
    state: &mut LoopState,
    checkpoint_path: &Path,
    progress_path: &Path,
    config: &LoopConfig,
    block: &Block,
    height: u32,
) -> Result<()> {
    let extras = prefetch_prevouts(source, block, state.utxo)?;
    state.total_prevout_fetches += extras.len() as u64;

    let orphans_before = state.orphan_sink.counters().snapshot();

    let outcome = extract_block_with_extras(
        secp,
        state.utxo,
        &extras,
        block,
        height,
        config.submit_deadline,
        sink,
        state.orphan_sink,
        chain,
    )
    .with_context(|| format!("extract block {height}"))?;
    state.total_sigs += outcome.verified as u64;
    state
        .tripwire
        .observe_block(outcome.verified, outcome.unverified_attempts);
    state.last_completed = height;

    state.metrics.blocks_processed_total.inc();
    state
        .metrics
        .signatures_submitted_total
        .inc_by(outcome.verified as u64);
    for ((reason, before), (after_reason, after)) in orphans_before
        .iter()
        .zip(state.orphan_sink.counters().snapshot())
    {
        debug_assert_eq!(*reason, after_reason, "orphan snapshot order is stable");
        if *reason == "total" {
            continue;
        }
        let delta = after - *before;
        if delta > 0 {
            state
                .metrics
                .orphans_total
                .with_label_values(&[*reason])
                .inc_by(delta);
        }
    }

    state
        .reorg_buffer
        .push(height, block.block_hash())
        .map_err(|e| anyhow!("reorg buffer push at {height}: {e}"))?;

    let at_end = config.end_height == Some(height);
    if height >= state.next_checkpoint || at_end {
        sink.flush()
            .with_context(|| format!("drain submit pool before checkpoint at h={height}"))?;
        checkpoint_now(
            state.utxo,
            checkpoint_path,
            progress_path,
            state.orphan_sink,
            height,
            &mut state.last_checkpointed,
            &state.reorg_buffer,
        )?;
        state
            .tripwire
            .checkpoint()
            .with_context(|| format!("zero-verified tripwire at checkpoint h={height}"))?;
        state.next_checkpoint = ((height / config.checkpoint_every) + 1) * config.checkpoint_every;
    }
    Ok(())
}

fn finalize(
    state: &mut LoopState,
    sink: &mut dyn SubmitSink,
    checkpoint_path: &Path,
    progress_path: &Path,
) -> Result<()> {
    sink.flush().context("drain submit pool at finalize")?;
    if state.last_completed > state.last_checkpointed {
        checkpoint_now(
            state.utxo,
            checkpoint_path,
            progress_path,
            state.orphan_sink,
            state.last_completed,
            &mut state.last_checkpointed,
            &state.reorg_buffer,
        )?;
        state.tripwire.checkpoint().with_context(|| {
            format!(
                "zero-verified tripwire at final checkpoint h={}",
                state.last_completed
            )
        })?;
    } else {
        state
            .orphan_sink
            .flush()
            .context("flush orphan sink on finalize")?;
    }
    info!(
        last_completed = state.last_completed,
        last_checkpointed = state.last_checkpointed,
        total_sigs = state.total_sigs,
        total_bundles = state.metrics.bundles_submitted_total.get(),
        total_prevout_fetches = state.total_prevout_fetches,
        "tip-follow loop finalized",
    );
    Ok(())
}

fn interruptible_sleep(dur: Duration, shutdown: &AtomicBool) -> bool {
    const TICK: Duration = Duration::from_millis(100);
    let deadline = Instant::now() + dur;
    loop {
        if shutdown.load(Ordering::SeqCst) {
            return true;
        }
        let now = Instant::now();
        if now >= deadline {
            return false;
        }
        std::thread::sleep(TICK.min(deadline - now));
    }
}

fn checkpoint_now(
    utxo: &UtxoSet,
    checkpoint_path: &Path,
    progress_path: &Path,
    orphan_sink: &mut OrphanSink,
    height: u32,
    last_checkpointed: &mut u32,
    reorg_buffer: &RingBuffer<u32, BlockHash>,
) -> Result<()> {
    let t0 = Instant::now();
    orphan_sink
        .flush()
        .context("flush orphan sink before checkpoint")?;
    let n = checkpoint::save(utxo, checkpoint_path)
        .with_context(|| format!("save UTXO checkpoint at h={height}"))?;
    let p = Progress {
        version: progress::FORMAT_VERSION,
        last_checkpointed_height: height,
        reorg_buffer: reorg_buffer.clone(),
    };
    progress::save(progress_path, &p).with_context(|| format!("save progress at h={height}"))?;
    *last_checkpointed = height;
    info!(
        "checkpoint @ h={height}: {n} utxos in {:.1}s",
        t0.elapsed().as_secs_f64()
    );
    Ok(())
}

fn prefetch_prevouts(
    source: &dyn BlockSource,
    block: &Block,
    utxo: &UtxoSet,
) -> Result<HashMap<OutPoint, TxOut>> {
    let mut same_block: HashSet<OutPoint> = HashSet::new();
    let mut needed_txids: HashSet<Txid> = HashSet::new();
    let mut needed_ops: Vec<OutPoint> = Vec::new();

    for (tx_idx, tx) in block.txdata.iter().enumerate() {
        if tx_idx == 0 {
            let txid = tx.compute_txid();
            for vout in 0..tx.output.len() {
                same_block.insert(OutPoint {
                    txid,
                    vout: vout as u32,
                });
            }
            continue;
        }
        for inp in &tx.input {
            let op = inp.previous_output;
            if same_block.contains(&op) {
                continue;
            }
            if utxo.get(&op).is_some() {
                continue;
            }
            needed_ops.push(op);
            needed_txids.insert(op.txid);
        }
        let txid = tx.compute_txid();
        for vout in 0..tx.output.len() {
            same_block.insert(OutPoint {
                txid,
                vout: vout as u32,
            });
        }
    }

    if needed_txids.is_empty() {
        return Ok(HashMap::new());
    }

    let txids: Vec<Txid> = needed_txids.into_iter().collect();
    let fetched: HashMap<Txid, Transaction> = txids
        .par_iter()
        .map(|txid| source.fetch_tx(txid).map(|tx| (*txid, tx)))
        .collect::<Result<HashMap<_, _>>>()?;

    let mut out = HashMap::with_capacity(needed_ops.len());
    for op in needed_ops {
        let tx = fetched
            .get(&op.txid)
            .ok_or_else(|| anyhow::anyhow!("prefetch missing tx {}", op.txid))?;
        let txout = tx
            .output
            .get(op.vout as usize)
            .ok_or_else(|| anyhow::anyhow!("prevout {} vout {} out of range", op.txid, op.vout))?
            .clone();
        out.insert(op, txout);
    }
    Ok(out)
}
