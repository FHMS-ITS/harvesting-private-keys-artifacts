use std::path::PathBuf;
use std::time::Duration;

use std::collections::HashMap;

use alloy_eips::eip7702::SignedAuthorization;
use alloy_primitives::{Address, Bytes, B256};
use alloy_rpc_types_eth::{BlockTransactions, Transaction};
use anyhow::{anyhow, bail, Context, Result};
use clap::Parser;
use ethereum_extractor::{
    auth7702,
    bundle::{self, ExtractedSig, SigKind},
    classify::{self, ClassifyError},
    config::Chain,
    metrics,
    progress::{self, ResumeMode},
    recover,
    rpc::{EthClient, RpcError},
    sink::GrpcSubmitSink,
    submit_pool::PooledGrpcSink,
    verify,
};
use extractor_common::reorg::{LinkedPush, RingBuffer};
use extractor_ratelimit::shared::{AsyncSharedPacer, RedisStoreAsync, SharedPotConfig};
use extractor_ratelimit::AsyncPacer;
use futures::stream::{self, StreamExt, TryStreamExt};
use prometheus::Registry;
use rayon::prelude::*;
use tokio::time::sleep;

/// Streaming-only Rust extractor for tier-(iii) EVM L1 chains. Submits every
/// observed ECDSA signature (outer tx + EIP-7702 inner auth) to `bn api`
/// via gRPC `SubmitStream`, one stream call per block. See
/// docs/extractors/ethereum.md for the full design.
#[derive(Debug, Parser)]
#[command(
    name = "ethereum-extractor",
    about = "Ethereum / Gnosis / Polygon / BSC signature extractor",
    long_about = None,
)]
struct Cli {
    /// Chain to drive. Selects the source name registered in bn.sources
    /// (ethereum, gnosis, polygon, bsc) and the per-chain protocol arms.
    #[arg(long, env = "BN_EXTRACTOR_CHAIN", value_enum)]
    chain: Chain,

    /// JSON-RPC endpoint of the chain's archive node. Required.
    #[arg(long, env = "BN_EXTRACTOR_RPC_URL")]
    rpc_url: String,

    /// `bn api` gRPC endpoint to submit Bundles to. Required.
    #[arg(long, env = "BN_API_URL")]
    bn_api_url: String,

    /// Block-fetch concurrency cap.
    #[arg(long, env = "BN_EXTRACTOR_RPC_CONCURRENCY", default_value_t = 4)]
    rpc_concurrency: u32,

    /// Concurrent in-flight `SubmitStream` calls to bn-api. The poll loop enqueues
    /// each block's bundles onto a pool of this many tasks and keeps fetching +
    /// recovering the next blocks, so submit round-trips overlap extraction instead
    /// of serialising behind each per-block ack — the backfill throughput fix (see
    /// docs/extractors/ethereum.md). At live tip one in flight is plenty; the
    /// default suits a deep backfill. Must be >= 1.
    #[arg(long, env = "BN_EXTRACTOR_SUBMIT_CONCURRENCY", default_value_t = 16, value_parser = clap::value_parser!(u32).range(1..))]
    submit_concurrency: u32,

    /// Override the per-chain default ring-buffer K.
    #[arg(long, env = "BN_EXTRACTOR_REORG_WINDOW")]
    reorg_window: Option<usize>,

    /// Blocks between progress.json checkpoints. The in-memory cursor advances
    /// optimistically on enqueue; each checkpoint first flushes the submit pool
    /// (every enqueued block durably acked) so the on-disk resume anchor never
    /// runs ahead of the ack frontier.
    #[arg(long, env = "BN_EXTRACTOR_CHECKPOINT_EVERY", default_value_t = 16)]
    checkpoint_every: u64,

    /// Explicit starting block. Overrides resume. Useful for backfill slices.
    #[arg(long, env = "BN_EXTRACTOR_START_BLOCK")]
    start_block: Option<u64>,

    /// Explicit stopping block (inclusive). Enables backfill mode.
    #[arg(long, env = "BN_EXTRACTOR_END_BLOCK")]
    end_block: Option<u64>,

    /// Working directory for progress.json. Per-chain subdirectory is
    /// derived from `--chain` so a single deployment can host multiple
    /// processes without colliding.
    #[arg(long, env = "BN_EXTRACTOR_STATE_DIR", default_value = "./progress")]
    state_dir: PathBuf,

    /// `--resume` mode.
    #[arg(long, value_enum, default_value_t = ResumeMode::Auto)]
    resume: ResumeMode,

    /// Per-call gRPC SubmitStream timeout. Bounds a single block submission
    /// to bound the worst-case stall on a wedged server (mirrors the cycle-7
    /// timeout the Bitcoin scanner adopted).
    #[arg(long, env = "BN_EXTRACTOR_SUBMIT_TIMEOUT_SECS", default_value_t = 30)]
    submit_timeout_secs: u64,

    /// Poll-loop pause between cycles when nothing new is available.
    #[arg(long, env = "BN_EXTRACTOR_POLL_INTERVAL_SECS", default_value_t = 2)]
    poll_interval_secs: u64,

    /// `host:port` to serve Prometheus `/metrics` on — e.g. `0.0.0.0:9100` as a
    /// compose service (unpublished, scraped in-network) or `127.0.0.1:9100` on a
    /// shared host. Unset (the default) runs no listener, so a bare-process run is
    /// unaffected. Exposes the `ethereum_extractor_*` counters so Grafana can graph
    /// keys/s (`rate(ethereum_extractor_bundles_submitted_total[5m])`) and sigs/s
    /// (`sum(rate(ethereum_extractor_extracted_total[5m]))`). Bind is fail-loud at
    /// startup; the same env var (`BN_METRICS_ADDR`) the other bn binaries use.
    #[arg(long, env = "BN_METRICS_ADDR")]
    metrics_addr: Option<String>,

    /// Cap the Bundles submitted to bn-api per second — one token per per-key
    /// Bundle (= one sig.ingest publish). A flood safety valve for a bulk backfill
    /// so a producer can't outrun the ingest worker's drain rate; it only delays the
    /// fetch thread's hand-off, never which signatures are emitted, their order, or
    /// any per-key cap. GLOBAL per process (paces before --submit-concurrency
    /// fan-out; the two do not multiply). Omit for uncapped. Must be > 0.
    /// Cap ONLY the producer running a bulk backfill; leave live tip-followers
    /// uncapped. Size it ABOVE the ingest worker's saturated drain rate, never below
    /// (that throttles a healthy fleet — scale ingest instead). See docs.
    #[arg(long, env = "BN_EXTRACTOR_MAX_BUNDLES_PER_SEC")]
    max_bundles_per_sec: Option<f64>,
}

fn check_start_block(start: u64, reorg_buffer: &RingBuffer<u64, B256>) -> Result<()> {
    if let Some(buffered_tip) = reorg_buffer.highest() {
        if start <= buffered_tip {
            bail!(
                "--start-block {start} would rewind into a populated reorg buffer (buffered tip \
                 {buffered_tip}): the ring buffer rejects a push at or below its tip, so extraction \
                 would crash-loop. To re-seed from {start}, clear the state volume (delete \
                 progress.json) first; or pass --start-block above {buffered_tip}."
            );
        }
    }
    Ok(())
}

#[tokio::main(flavor = "multi_thread")]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .init();
    let cli = Cli::parse();
    if let Some(r) = cli.max_bundles_per_sec {
        extractor_ratelimit::check_rate(r).map_err(|e| anyhow!("--max-bundles-per-sec {e}"))?;
    }
    let shared_pot = SharedPotConfig::from_env().map_err(|e| anyhow!("shared pot: {e}"))?;
    let chain = cli.chain;
    let source = chain.source_name();
    let reorg_window = cli
        .reorg_window
        .unwrap_or_else(|| chain.default_reorg_window());

    let progress_path = cli.state_dir.join(source).join("progress.json");
    let mut progress = progress::resolve(cli.resume, &progress_path, reorg_window)
        .with_context(|| format!("resolve progress at {}", progress_path.display()))?;
    if let Some(start) = cli.start_block {
        check_start_block(start, &progress.reorg_buffer)?;
        progress.last_extracted_height = start.saturating_sub(1);
    }

    let registry = Registry::new();
    let metrics = metrics::Metrics::new(&registry, chain.chain_label())?;

    if let Some(addr) = cli.metrics_addr.as_deref().filter(|s| !s.is_empty()) {
        let socket_addr: std::net::SocketAddr = addr
            .parse()
            .with_context(|| format!("parse --metrics-addr {addr:?}"))?;
        let listener = tokio::net::TcpListener::bind(socket_addr)
            .await
            .with_context(|| format!("bind metrics listener on {socket_addr}"))?;
        let registry = registry.clone();
        tokio::spawn(async move {
            if let Err(e) = extractor_common::metrics::serve(listener, registry).await {
                tracing::error!(error = %e, "metrics listener exited");
            }
        });
        tracing::info!(metrics_addr = %socket_addr, "metrics listener started");
    }

    let rpc = EthClient::new(&cli.rpc_url)?;
    let grpc = GrpcSubmitSink::connect(
        &cli.bn_api_url,
        Duration::from_secs(cli.submit_timeout_secs),
    )
    .await?;
    let mut sink = PooledGrpcSink::new(
        grpc,
        cli.submit_concurrency as usize,
        metrics.bundles_submitted_total.clone(),
    );

    tracing::info!(
        chain = ?chain,
        chain_id = chain.chain_id(),
        source,
        rpc_url = %cli.rpc_url,
        bn_api_url = %cli.bn_api_url,
        rpc_concurrency = cli.rpc_concurrency,
        submit_concurrency = cli.submit_concurrency,
        reorg_window,
        checkpoint_every = cli.checkpoint_every,
        last_extracted_height = progress.last_extracted_height,
        end_block = ?cli.end_block,
        max_bundles_per_sec = ?cli.max_bundles_per_sec,
        shared_pot_url = ?shared_pot.as_ref().map(|c| c.url.as_str()),
        shared_pot_fail_mode = ?shared_pot.as_ref().map(|c| c.fail_mode),
        "ethereum-extractor starting",
    );

    let mut bundle_pacer = cli.max_bundles_per_sec.map(AsyncPacer::new);

    let mut shared_pacer = match &shared_pot {
        Some(cfg) => Some(AsyncSharedPacer::new(
            RedisStoreAsync::new(&cfg.url).map_err(|e| anyhow!("shared pot: {e}"))?,
            cfg.fail_mode,
            metrics.shared_pot_sink(),
        )),
        None => None,
    };

    let shutdown = tokio::signal::ctrl_c();
    tokio::pin!(shutdown);

    loop {
        tokio::select! {
            _ = &mut shutdown => {
                tracing::info!("SIGINT — flushing submit pool + progress and exiting");
                sink.flush().await.context("drain submit pool on shutdown")?;
                progress::save(&progress_path, &progress)?;
                return Ok(());
            }
            res = run_one_cycle(
                &rpc,
                &mut sink,
                &metrics,
                chain,
                source,
                &mut progress,
                &progress_path,
                cli.checkpoint_every,
                cli.end_block,
                cli.rpc_concurrency,
                bundle_pacer.as_mut(),
                shared_pacer.as_mut(),
            ) => {
                if let CycleOutcome::AdvancedTo(height) = res? {
                    if let Some(end) = cli.end_block {
                        if height >= end {
                            tracing::info!(
                                last_extracted_height = height,
                                "reached --end-block — flushing progress and exiting"
                            );
                            progress::save(&progress_path, &progress)?;
                            return Ok(());
                        }
                    }
                }
                sleep(Duration::from_secs(cli.poll_interval_secs)).await;
            },
        }
    }
}

enum CycleOutcome {
    AdvancedTo(u64),
    AtTip,
}

#[allow(clippy::too_many_arguments)]
async fn run_one_cycle(
    rpc: &EthClient,
    sink: &mut PooledGrpcSink,
    metrics: &metrics::Metrics,
    chain: Chain,
    source: &str,
    progress: &mut progress::Progress,
    progress_path: &std::path::Path,
    checkpoint_every: u64,
    end_block: Option<u64>,
    rpc_concurrency: u32,
    mut pacer: Option<&mut AsyncPacer>,
    mut shared: Option<&mut AsyncSharedPacer<RedisStoreAsync>>,
) -> Result<CycleOutcome> {
    sink.flush()
        .await
        .context("drain submit pool at cycle start")?;

    let tip = rpc.block_number().await.context("eth_blockNumber")?;

    let mut start = progress.last_extracted_height + 1;
    if let Some(divergent) = detect_reorg(rpc, tip, &progress.reorg_buffer, rpc_concurrency).await?
    {
        tracing::warn!(
            source,
            divergent_height = divergent,
            buffered_tip = progress.last_extracted_height,
            "reorg detected, re-extracting from divergent height",
        );
        metrics
            .reorg_events_total
            .with_label_values(&[extractor_common::metrics::depth_bucket(
                progress.last_extracted_height.saturating_sub(divergent),
            )])
            .inc();
        progress
            .reorg_buffer
            .rewrite_from(divergent, &[])
            .map_err(|e| anyhow!("rewrite_from: {e}"))?;
        progress.last_extracted_height = divergent.saturating_sub(1);
        start = divergent;
    }

    metrics.progress.chain_tip_height.set(tip as i64);
    metrics
        .progress
        .processed_height
        .set(progress.last_extracted_height as i64);
    let stop = match end_block {
        Some(end) => tip.min(end),
        None => tip,
    };
    if start > stop {
        return Ok(CycleOutcome::AtTip);
    }

    let mut last_height = progress.last_extracted_height;
    let concurrency = rpc_concurrency.max(1) as usize;
    let fetch_stream = stream::iter(start..=stop)
        .map(|height| {
            let rpc = rpc.clone();
            async move {
                let block = rpc
                    .get_block_by_number(height, true)
                    .await
                    .with_context(|| format!("eth_getBlockByNumber {height}"))?
                    .ok_or_else(|| anyhow!("node returned null for block {height}"))?;
                anyhow::Ok((height, block))
            }
        })
        .buffered(concurrency);
    tokio::pin!(fetch_stream);
    while let Some(fetched) = fetch_stream.next().await {
        let (height, block) = fetched?;
        let block_hash = block.header.hash;
        let block_parent_hash = block.header.parent_hash;
        let txs = match block.transactions {
            BlockTransactions::Full(v) => v,
            BlockTransactions::Hashes(_) | BlockTransactions::Uncle => {
                bail!("block {height}: RPC returned tx hashes only — extractor needs full txs");
            }
        };
        let extracted = extract_block(chain, height, txs, rpc, metrics).await?;
        let bundles = bundle::assemble_block(source, extracted);

        if !bundles.is_empty() {
            let n = bundles.len() as u64;
            if let Some(p) = pacer.as_deref_mut() {
                p.pace(n).await;
            }
            if let Some(sp) = shared.as_deref_mut() {
                sp.charge(n).await.map_err(|e| anyhow!("shared pot: {e}"))?;
            }
            sink.submit_block(bundles)
                .await
                .with_context(|| format!("enqueue block {height} for submit"))?;
        }

        match progress
            .reorg_buffer
            .push_if_linked(height, block_hash, block_parent_hash)
            .map_err(|e| anyhow!("reorg buffer push at {height}: {e}"))?
        {
            LinkedPush::Pushed => {}
            LinkedPush::LinkBroken => {
                tracing::warn!(
                    source,
                    height,
                    "parent-hash break mid-cycle (reorg in flight) — ending cycle for re-check",
                );
                break;
            }
        }
        progress.last_extracted_height = height;
        last_height = height;
        metrics.progress.processed_height.set(height as i64);

        if height % checkpoint_every == 0 {
            sink.flush()
                .await
                .with_context(|| format!("drain submit pool before checkpoint at {height}"))?;
            progress::save(progress_path, progress)
                .with_context(|| format!("checkpoint at {height}"))?;
        }
    }

    sink.flush()
        .await
        .context("drain submit pool at end of cycle")?;
    progress::save(progress_path, progress).context("end-of-cycle checkpoint")?;
    Ok(CycleOutcome::AdvancedTo(last_height))
}

trait ReorgHashSource: Clone + Send + Sync + 'static {
    fn block_hash_at(
        &self,
        height: u64,
    ) -> impl std::future::Future<Output = Result<Option<B256>, RpcError>> + Send;
}

impl ReorgHashSource for EthClient {
    async fn block_hash_at(&self, height: u64) -> Result<Option<B256>, RpcError> {
        self.get_block_hash(height).await
    }
}

async fn detect_reorg<R: ReorgHashSource>(
    rpc: &R,
    tip: u64,
    buffer: &RingBuffer<u64, B256>,
    rpc_concurrency: u32,
) -> Result<Option<u64>> {
    let Some(buf_high) = buffer.highest() else {
        return Ok(None);
    };
    let check_h = tip.min(buf_high);
    let fast_ok = match buffer.hash_at(check_h) {
        Some(buffered) => {
            let fresh = rpc
                .block_hash_at(check_h)
                .await
                .with_context(|| format!("reorg fast-check block {check_h}"))?;
            fresh == Some(buffered) && tip >= buf_high
        }
        None => false,
    };
    if fast_ok {
        return Ok(None);
    }
    let heights: Vec<u64> = buffer.heights().into_iter().filter(|h| *h <= tip).collect();
    let fresh: Vec<(u64, B256)> = stream::iter(heights)
        .map(|h| {
            let rpc = rpc.clone();
            async move {
                let hash = rpc
                    .block_hash_at(h)
                    .await
                    .with_context(|| format!("reorg-check block {h}"))?;
                anyhow::Ok(hash.map(|hash| (h, hash)))
            }
        })
        .buffer_unordered(rpc_concurrency.max(1) as usize)
        .try_collect::<Vec<Option<(u64, B256)>>>()
        .await?
        .into_iter()
        .flatten()
        .collect();
    Ok(buffer.find_divergence_present_only(&fresh))
}

#[allow(clippy::large_enum_variant)]
#[derive(Debug)]
enum AuthOutcome {
    Emit {
        sig: ExtractedSig,
        authority: Address,
        target: Address,
    },
    Skip {
        reason: &'static str,
    },
}

fn process_auth(
    auth: &SignedAuthorization,
    auth_index: u32,
    tx_hash: B256,
    block_number: u64,
) -> AuthOutcome {
    let classified = match auth7702::classify_authorization(auth, auth_index) {
        Ok(c) => c,
        Err(auth7702::AuthError::NoSignature) => {
            return AuthOutcome::Skip {
                reason: "auth_no_signature",
            }
        }
        Err(auth7702::AuthError::BadParity(raw_parity)) => {
            tracing::warn!(
                block = block_number,
                txid = %tx_hash,
                auth_index,
                raw_parity,
                "skipping auth: y_parity is neither 0/1 nor legacy 27/28",
            );
            return AuthOutcome::Skip {
                reason: "auth_bad_parity",
            };
        }
    };
    let recovered = match recover::recover_signer(
        classified.msg_hash,
        classified.r,
        classified.s,
        classified.y_parity,
    ) {
        Ok(r) => r,
        Err(e) => {
            tracing::warn!(
                block = block_number,
                txid = %tx_hash,
                auth_index,
                error = %e,
                "skipping auth: signature did not recover",
            );
            return AuthOutcome::Skip {
                reason: "auth_unrecoverable",
            };
        }
    };
    AuthOutcome::Emit {
        sig: ExtractedSig {
            pubkey_compressed: recovered.pubkey_compressed,
            msg_hash: classified.msg_hash.0,
            r: classified.r,
            s: classified.s,
            tx_hash: tx_hash.0,
            block_number,
            kind: SigKind::Auth7702 {
                auth_index: classified.auth_index,
                auth_chain_id: classified.chain_id,
            },
        },
        authority: recovered.address,
        target: *auth.address(),
    }
}

#[allow(clippy::large_enum_variant)]
#[derive(Debug)]
enum TxOutcome {
    Signed {
        outer: ExtractedSig,
        auths: Vec<AuthOutcome>,
    },
    SkippedOuter {
        reason: &'static str,
    },
}

#[derive(Debug)]
enum RecoverHalt {
    Mismatch(String),
    Recover(String),
}

fn recover_block(
    chain: Chain,
    height: u64,
    txs: Vec<Transaction>,
) -> Result<Vec<TxOutcome>, RecoverHalt> {
    txs.par_iter()
        .map(|tx| recover_one_tx(chain, height, tx))
        .collect()
}

fn recover_one_tx(chain: Chain, height: u64, tx: &Transaction) -> Result<TxOutcome, RecoverHalt> {
    let classified = match classify::classify_envelope(&tx.inner) {
        Ok(c) => c,
        Err(ClassifyError::NoSignature) => {
            let tx_hash = tx.inner.tx_hash();
            tracing::warn!(
                chain = ?chain,
                block = height,
                txid = %tx_hash,
                reason = "no_signature",
                "skipping unsigned tx",
            );
            return Ok(TxOutcome::SkippedOuter {
                reason: "no_signature",
            });
        }
        Err(ClassifyError::UnsupportedEnvelope) => {
            let tx_hash = tx.inner.tx_hash();
            tracing::warn!(
                chain = ?chain,
                block = height,
                txid = %tx_hash,
                reason = "unsupported_envelope",
                "skipping tx of an unsupported (future) envelope type — add a classify arm",
            );
            return Ok(TxOutcome::SkippedOuter {
                reason: "unsupported_envelope",
            });
        }
    };

    let recovered = recover::recover_signer(
        classified.msg_hash,
        classified.r,
        classified.s,
        classified.y_parity,
    )
    .map_err(|e| {
        RecoverHalt::Recover(format!(
            "recover signer for block {height} tx {}: {e}",
            classified.tx_hash
        ))
    })?;

    verify::verify_from(recovered.address, tx.from).map_err(|e| {
        RecoverHalt::Mismatch(format!(
            "block {height} tx {} from-mismatch: {e}",
            classified.tx_hash
        ))
    })?;

    let outer = ExtractedSig {
        pubkey_compressed: recovered.pubkey_compressed,
        msg_hash: classified.msg_hash.0,
        r: classified.r,
        s: classified.s,
        tx_hash: classified.tx_hash.0,
        block_number: height,
        kind: SigKind::OuterTx,
    };

    let mut auths: Vec<AuthOutcome> = Vec::new();
    if let alloy_consensus::TxEnvelope::Eip7702(signed) = &tx.inner {
        for (idx, auth) in signed.tx().authorization_list.iter().enumerate() {
            let auth_idx = u32::try_from(idx).map_err(|_| {
                RecoverHalt::Recover(format!(
                    "block {height} tx {}: authorization_list idx {idx} exceeds u32::MAX",
                    classified.tx_hash
                ))
            })?;
            auths.push(process_auth(auth, auth_idx, classified.tx_hash, height));
        }
    }
    Ok(TxOutcome::Signed { outer, auths })
}

async fn extract_block(
    chain: Chain,
    height: u64,
    txs: Vec<Transaction>,
    rpc: &EthClient,
    metrics: &metrics::Metrics,
) -> Result<Vec<ExtractedSig>> {
    let outcomes = tokio::task::spawn_blocking(move || recover_block(chain, height, txs))
        .await
        .map_err(|e| anyhow!("recover task join for block {height}: {e}"))?;
    let outcomes = match outcomes {
        Ok(v) => v,
        Err(RecoverHalt::Mismatch(msg)) => {
            metrics
                .mismatch_total
                .with_label_values(&["outer_tx"])
                .inc();
            bail!(msg);
        }
        Err(RecoverHalt::Recover(msg)) => bail!(msg),
    };

    let mut sigs: Vec<ExtractedSig> = Vec::new();
    let mut pending_auths: Vec<PendingAuthVerify> = Vec::new();
    for outcome in outcomes {
        match outcome {
            TxOutcome::SkippedOuter { reason } => {
                metrics.skipped_total.with_label_values(&[reason]).inc();
            }
            TxOutcome::Signed { outer, auths } => {
                sigs.push(outer);
                metrics
                    .extracted_total
                    .with_label_values(&["outer_tx"])
                    .inc();
                for auth in auths {
                    match auth {
                        AuthOutcome::Emit {
                            sig,
                            authority,
                            target,
                        } => {
                            sigs.push(sig);
                            pending_auths.push(PendingAuthVerify { authority, target });
                        }
                        AuthOutcome::Skip { reason } => {
                            metrics.skipped_total.with_label_values(&[reason]).inc();
                        }
                    }
                }
            }
        }
    }
    verify_pending_auths(rpc, height, &pending_auths, metrics).await;
    Ok(sigs)
}

struct PendingAuthVerify {
    authority: Address,
    target: Address,
}

fn auth_verify_label(codes: &HashMap<Address, Bytes>, p: &PendingAuthVerify) -> &'static str {
    match codes.get(&p.authority) {
        Some(code) => verify::classify_auth_code(code, p.target).metric_label(),
        None => "auth7702_verify_unavailable",
    }
}

async fn verify_pending_auths(
    rpc: &EthClient,
    height: u64,
    pending: &[PendingAuthVerify],
    metrics: &metrics::Metrics,
) {
    if pending.is_empty() {
        return;
    }
    let mut distinct: Vec<Address> = Vec::new();
    let mut seen: std::collections::HashSet<Address> = std::collections::HashSet::new();
    for p in pending {
        if seen.insert(p.authority) {
            distinct.push(p.authority);
        }
    }
    let codes = match rpc.get_code_batch(&distinct, height).await {
        Ok(map) => map,
        Err(e) => {
            tracing::warn!(
                block = height,
                error = %e,
                auths = pending.len(),
                "batched eth_getCode failed — labelling auth verifies unavailable",
            );
            HashMap::new()
        }
    };
    for p in pending {
        metrics
            .extracted_total
            .with_label_values(&[auth_verify_label(&codes, p)])
            .inc();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloy_eips::eip7702::{Authorization, SignedAuthorization};
    use alloy_primitives::U256;

    use alloy_consensus::{SignableTransaction, TxEip1559, TxEip7702, TxEnvelope};
    use alloy_primitives::{PrimitiveSignature, TxKind};
    use k256::ecdsa::{signature::hazmat::PrehashSigner, RecoveryId, Signature, SigningKey};

    fn tx_signing_key(seed: u64) -> SigningKey {
        use sha2::{Digest, Sha256};
        let mut attempt = seed;
        loop {
            let hash = Sha256::digest(attempt.to_be_bytes());
            let bytes: &[u8; 32] = hash.as_ref();
            if let Ok(sk) = SigningKey::from_bytes(bytes.into()) {
                return sk;
            }
            attempt = attempt.wrapping_add(1);
        }
    }

    fn addr_of(sk: &SigningKey) -> Address {
        use sha3::{Digest, Keccak256};
        let uncompressed = sk.verifying_key().to_encoded_point(false);
        let mut h = Keccak256::new();
        h.update(&uncompressed.as_bytes()[1..]);
        let digest = h.finalize();
        let mut addr = [0u8; 20];
        addr.copy_from_slice(&digest[12..]);
        Address::from(addr)
    }

    fn prim_sign(sk: &SigningKey, hash: B256) -> PrimitiveSignature {
        let (sig, rid): (Signature, RecoveryId) = sk.sign_prehash(hash.as_slice()).expect("sign");
        PrimitiveSignature::from_scalars_and_parity(
            B256::from_slice(&sig.r().to_bytes()),
            B256::from_slice(&sig.s().to_bytes()),
            u8::from(rid) == 1,
        )
    }

    fn wrap_tx(env: TxEnvelope, from: Address) -> Transaction {
        Transaction {
            inner: env,
            block_hash: None,
            block_number: Some(1),
            transaction_index: Some(0),
            effective_gas_price: None,
            from,
        }
    }

    fn eip1559(nonce: u64) -> TxEip1559 {
        TxEip1559 {
            chain_id: 1,
            nonce,
            gas_limit: 21_000,
            max_fee_per_gas: 2_000_000_000,
            max_priority_fee_per_gas: 1_000_000_000,
            to: TxKind::Call(Address::repeat_byte(0x99)),
            value: U256::from(42u64),
            access_list: Default::default(),
            input: Bytes::default(),
        }
    }

    #[test]
    fn recover_one_tx_emits_signed_outer_with_expected_fields() {
        let sk = tx_signing_key(101);
        let from = addr_of(&sk);
        let tx = eip1559(7);
        let sighash = tx.signature_hash();
        let env: TxEnvelope = tx.into_signed(prim_sign(&sk, sighash)).into();
        let wrapped = wrap_tx(env, from);
        match recover_one_tx(Chain::Ethereum, 100, &wrapped) {
            Ok(TxOutcome::Signed { outer, auths }) => {
                assert!(auths.is_empty(), "an EIP-1559 tx carries no inner auths");
                assert_eq!(outer.kind, SigKind::OuterTx);
                assert_eq!(outer.block_number, 100);
                assert_eq!(
                    outer.pubkey_compressed.as_slice(),
                    sk.verifying_key().to_encoded_point(true).as_bytes(),
                    "recovered pubkey = signer",
                );
                assert_eq!(outer.msg_hash, sighash.0, "msg_hash is the tx sighash");
            }
            other => panic!("expected Signed, got {other:?}"),
        }
    }

    #[test]
    fn recover_one_tx_halts_on_from_mismatch() {
        let sk = tx_signing_key(202);
        let wrong_from = Address::repeat_byte(0x11);
        assert_ne!(addr_of(&sk), wrong_from);
        let tx = eip1559(0);
        let sighash = tx.signature_hash();
        let env: TxEnvelope = tx.into_signed(prim_sign(&sk, sighash)).into();
        let wrapped = wrap_tx(env, wrong_from);
        match recover_one_tx(Chain::Ethereum, 100, &wrapped) {
            Err(RecoverHalt::Mismatch(msg)) => assert!(msg.contains("from-mismatch"), "{msg}"),
            other => panic!("expected RecoverHalt::Mismatch, got {other:?}"),
        }
    }

    #[test]
    fn recover_one_tx_skips_unsigned_outer() {
        let tx = eip1559(0);
        let zero_sig = PrimitiveSignature::from_scalars_and_parity(B256::ZERO, B256::ZERO, false);
        let env: TxEnvelope = tx.into_signed(zero_sig).into();
        let wrapped = wrap_tx(env, Address::repeat_byte(0x00));
        match recover_one_tx(Chain::Ethereum, 100, &wrapped) {
            Ok(TxOutcome::SkippedOuter { reason }) => assert_eq!(reason, "no_signature"),
            other => panic!("expected SkippedOuter no_signature, got {other:?}"),
        }
    }

    #[test]
    fn recover_one_tx_preserves_auth_list_order() {
        let outer_sk = tx_signing_key(303);
        let outer_from = addr_of(&outer_sk);
        let auth_sk = tx_signing_key(404);
        let mk_auth = |target: Address, nonce: u64| -> SignedAuthorization {
            let a = Authorization {
                chain_id: 1,
                address: target,
                nonce,
            };
            let digest = a.signature_hash();
            let (sig, rid): (Signature, RecoveryId) =
                auth_sk.sign_prehash(digest.as_slice()).expect("sign auth");
            SignedAuthorization::new_unchecked(
                a,
                u8::from(rid),
                U256::from_be_slice(&sig.r().to_bytes()),
                U256::from_be_slice(&sig.s().to_bytes()),
            )
        };
        let target_a = Address::repeat_byte(0xAA);
        let target_b = Address::repeat_byte(0xBB);

        let tx = TxEip7702 {
            chain_id: 1,
            nonce: 0,
            gas_limit: 100_000,
            max_fee_per_gas: 2_000_000_000,
            max_priority_fee_per_gas: 1_000_000_000,
            to: Address::repeat_byte(0x99),
            value: U256::ZERO,
            access_list: Default::default(),
            authorization_list: vec![mk_auth(target_a, 0), mk_auth(target_b, 1)],
            input: Bytes::default(),
        };
        let sighash = tx.signature_hash();
        let env: TxEnvelope = tx.into_signed(prim_sign(&outer_sk, sighash)).into();
        let wrapped = wrap_tx(env, outer_from);

        match recover_one_tx(Chain::Ethereum, 100, &wrapped) {
            Ok(TxOutcome::Signed { outer, auths }) => {
                assert_eq!(outer.kind, SigKind::OuterTx);
                assert_eq!(auths.len(), 2, "both auths returned");
                match (&auths[0], &auths[1]) {
                    (
                        AuthOutcome::Emit {
                            target: t0,
                            sig: s0,
                            ..
                        },
                        AuthOutcome::Emit {
                            target: t1,
                            sig: s1,
                            ..
                        },
                    ) => {
                        assert_eq!(*t0, target_a, "auth 0 keeps list position 0");
                        assert_eq!(*t1, target_b, "auth 1 keeps list position 1");
                        assert_eq!(
                            s0.kind,
                            SigKind::Auth7702 {
                                auth_index: 0,
                                auth_chain_id: 1
                            }
                        );
                        assert_eq!(
                            s1.kind,
                            SigKind::Auth7702 {
                                auth_index: 1,
                                auth_chain_id: 1
                            }
                        );
                    }
                    other => panic!("expected two Emit auths in order, got {other:?}"),
                }
            }
            other => panic!("expected Signed with 2 auths, got {other:?}"),
        }
    }

    #[test]
    fn process_auth_skips_unnormalizable_parity_without_halting() {
        let auth = Authorization {
            chain_id: 1,
            address: Address::repeat_byte(0xAA),
            nonce: 0,
        };
        let signed =
            SignedAuthorization::new_unchecked(auth, 5, U256::from(1u64), U256::from(2u64));
        match process_auth(&signed, 0, B256::ZERO, 100) {
            AuthOutcome::Skip { reason } => assert_eq!(reason, "auth_bad_parity"),
            other => panic!("expected Skip, got {other:?}"),
        }
    }

    #[test]
    fn process_auth_emits_and_recovers_authority_for_legacy_v_auth() {
        use k256::ecdsa::{signature::hazmat::PrehashSigner, RecoveryId, Signature, SigningKey};
        use sha3::{Digest, Keccak256};
        let sk = SigningKey::from_bytes(&[0x5Cu8; 32].into()).expect("scalar");
        let uncompressed = sk.verifying_key().to_encoded_point(false);
        let mut h = Keccak256::new();
        h.update(&uncompressed.as_bytes()[1..]);
        let digest_bytes = h.finalize();
        let mut addr = [0u8; 20];
        addr.copy_from_slice(&digest_bytes[12..]);
        let expected = Address::from(addr);

        let auth = Authorization {
            chain_id: 1,
            address: Address::repeat_byte(0xDD),
            nonce: 7,
        };
        let digest = auth.signature_hash();
        let (sig, rid): (Signature, RecoveryId) = sk.sign_prehash(digest.as_slice()).expect("sign");
        let signed = SignedAuthorization::new_unchecked(
            auth,
            27 + u8::from(rid),
            U256::from_be_slice(&sig.r().to_bytes()),
            U256::from_be_slice(&sig.s().to_bytes()),
        );
        match process_auth(&signed, 3, B256::repeat_byte(0xAB), 100) {
            AuthOutcome::Emit {
                sig: es,
                authority,
                target,
            } => {
                assert_eq!(authority, expected, "recovered authority = signer");
                assert_eq!(target, Address::repeat_byte(0xDD));
                assert_eq!(
                    es.kind,
                    SigKind::Auth7702 {
                        auth_index: 3,
                        auth_chain_id: 1
                    }
                );
            }
            other => panic!("expected Emit, got {other:?}"),
        }
    }

    #[test]
    fn auth_verify_label_maps_code_map_to_outcome_labels() {
        let authority = Address::repeat_byte(0x11);
        let target = Address::repeat_byte(0x22);
        let p = PendingAuthVerify { authority, target };

        let mut matched = HashMap::new();
        let mut code = vec![0xef, 0x01, 0x00];
        code.extend_from_slice(target.as_slice());
        matched.insert(authority, Bytes::from(code));
        assert_eq!(auth_verify_label(&matched, &p), "auth7702_verified");

        let mut empty_code = HashMap::new();
        empty_code.insert(authority, Bytes::new());
        assert_eq!(auth_verify_label(&empty_code, &p), "auth7702_not_applied");

        let absent: HashMap<Address, Bytes> = HashMap::new();
        assert_eq!(
            auth_verify_label(&absent, &p),
            "auth7702_verify_unavailable"
        );
    }

    #[test]
    fn auth_verify_label_resolves_two_auths_sharing_one_authority() {
        let authority = Address::repeat_byte(0x33);
        let t1 = Address::repeat_byte(0x44);
        let t2 = Address::repeat_byte(0x55);
        let mut codes = HashMap::new();
        let mut code = vec![0xef, 0x01, 0x00];
        code.extend_from_slice(t1.as_slice());
        codes.insert(authority, Bytes::from(code));

        let p1 = PendingAuthVerify {
            authority,
            target: t1,
        };
        let p2 = PendingAuthVerify {
            authority,
            target: t2,
        };
        assert_eq!(auth_verify_label(&codes, &p1), "auth7702_verified");
        assert_eq!(
            auth_verify_label(&codes, &p2),
            "auth7702_other_delegation",
            "the second auth for the same authority is labelled against its own target",
        );
    }

    #[test]
    fn start_block_at_or_below_reorg_buffer_tip_is_rejected() {
        let mut rb: RingBuffer<u64, B256> = RingBuffer::new(128);
        rb.push(100, B256::ZERO).expect("push");
        rb.push(105, B256::ZERO).expect("push");
        assert!(
            check_start_block(106, &rb).is_ok(),
            "a start above the buffered tip is a forward jump — allowed",
        );
        assert!(
            check_start_block(105, &rb).is_err(),
            "a start AT the buffered tip would fail the first push",
        );
        assert!(
            check_start_block(50, &rb).is_err(),
            "a start below the buffered tip would rewind into the buffer",
        );
        let empty = RingBuffer::new(128);
        assert!(
            check_start_block(50, &empty).is_ok(),
            "an empty buffer (fresh seed) never conflicts",
        );
    }

    #[test]
    fn cli_parses_max_bundles_per_sec_flag_and_env() {
        let base = [
            "ethereum-extractor",
            "--chain",
            "ethereum",
            "--rpc-url",
            "http://rpc.invalid",
            "--bn-api-url",
            "http://api.invalid",
        ];

        std::env::remove_var("BN_EXTRACTOR_MAX_BUNDLES_PER_SEC");

        let with_flag =
            Cli::try_parse_from(base.iter().copied().chain(["--max-bundles-per-sec", "5.0"]))
                .expect("parse with --max-bundles-per-sec");
        assert_eq!(with_flag.max_bundles_per_sec, Some(5.0));

        let without = Cli::try_parse_from(base).expect("parse without the flag");
        assert_eq!(without.max_bundles_per_sec, None);

        std::env::set_var("BN_EXTRACTOR_MAX_BUNDLES_PER_SEC", "12.5");
        let from_env = Cli::try_parse_from(base).expect("parse from env");
        assert_eq!(from_env.max_bundles_per_sec, Some(12.5));
        std::env::remove_var("BN_EXTRACTOR_MAX_BUNDLES_PER_SEC");
    }

    use std::sync::{Arc, Mutex};

    fn bh(n: u8) -> B256 {
        B256::repeat_byte(n)
    }

    #[derive(Clone)]
    struct FakeRpc {
        hashes: HashMap<u64, B256>,
        calls: Arc<Mutex<Vec<u64>>>,
    }

    impl FakeRpc {
        fn new(hashes: &[(u64, B256)]) -> Self {
            Self {
                hashes: hashes.iter().copied().collect(),
                calls: Arc::new(Mutex::new(Vec::new())),
            }
        }
        fn calls(&self) -> Vec<u64> {
            self.calls.lock().expect("calls lock").clone()
        }
    }

    impl ReorgHashSource for FakeRpc {
        async fn block_hash_at(&self, height: u64) -> Result<Option<B256>, RpcError> {
            self.calls.lock().expect("calls lock").push(height);
            Ok(self.hashes.get(&height).copied())
        }
    }

    fn buffer(lo: u64, hi: u64) -> RingBuffer<u64, B256> {
        let mut buf: RingBuffer<u64, B256> = RingBuffer::new(128);
        for hgt in lo..hi {
            buf.push(hgt, bh(hgt as u8)).expect("push");
        }
        buf
    }

    #[tokio::test]
    async fn detect_reorg_fast_path_no_divergence_is_o1() {
        let buf = buffer(100, 104);
        let rpc = FakeRpc::new(&[(103, bh(103)), (104, bh(104)), (105, bh(105))]);
        let divergent = detect_reorg(&rpc, 105, &buf, 4).await.expect("detect");
        assert_eq!(
            divergent, None,
            "matching tip hash + longer chain ⇒ no reorg"
        );
        assert_eq!(
            rpc.calls(),
            vec![103],
            "O(1): only the highest buffered height is checked, not all K",
        );
    }

    #[tokio::test]
    async fn detect_reorg_tip_mismatch_deep_walks_to_lowest_divergent() {
        let buf = buffer(100, 104);
        let rpc = FakeRpc::new(&[
            (100, bh(100)),
            (101, bh(101)),
            (102, bh(0xff)),
            (103, bh(0xee)),
        ]);
        let divergent = detect_reorg(&rpc, 103, &buf, 4).await.expect("detect");
        assert_eq!(divergent, Some(102), "lowest divergent height wins");
        assert!(
            rpc.calls().iter().all(|h| *h <= 103),
            "the deep walk never requests a height above the tip",
        );
    }

    #[tokio::test]
    async fn detect_reorg_head_below_buffer_is_not_a_reorg_when_consistent() {
        let buf = buffer(100, 104);
        let rpc = FakeRpc::new(&[(100, bh(100)), (101, bh(101))]);
        let divergent = detect_reorg(&rpc, 101, &buf, 4).await.expect("detect");
        assert_eq!(divergent, None, "absent above-head heights are not a reorg");
        assert!(
            rpc.calls().iter().all(|h| *h <= 101),
            "never requests a height above the current head",
        );
    }

    #[tokio::test]
    async fn detect_reorg_head_below_buffer_still_catches_real_divergence() {
        let buf = buffer(100, 104);
        let rpc = FakeRpc::new(&[(100, bh(100)), (101, bh(0xff))]);
        let divergent = detect_reorg(&rpc, 101, &buf, 4).await.expect("detect");
        assert_eq!(divergent, Some(101));
    }

    #[tokio::test]
    async fn detect_reorg_fast_check_null_falls_back_without_false_reorg() {
        let buf = buffer(100, 104);
        let rpc = FakeRpc::new(&[(100, bh(100)), (101, bh(101)), (102, bh(102))]);
        let divergent = detect_reorg(&rpc, 103, &buf, 4).await.expect("detect");
        assert_eq!(
            divergent, None,
            "a transient null at the tip is not a reorg"
        );
    }

    #[tokio::test]
    async fn detect_reorg_empty_buffer_is_none_without_rpc() {
        let buf: RingBuffer<u64, B256> = RingBuffer::new(128);
        let rpc = FakeRpc::new(&[]);
        let divergent = detect_reorg(&rpc, 999, &buf, 4).await.expect("detect");
        assert_eq!(divergent, None);
        assert!(rpc.calls().is_empty(), "no buffer ⇒ no hash lookups");
    }
}
