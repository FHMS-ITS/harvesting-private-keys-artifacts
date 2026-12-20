use anyhow::{Context, Result};
use clap::Parser;
use prometheus::Registry;
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tracing::info;

use bitcoin_sig_extract::chain::{ChainParams, Source};
use bitcoin_sig_extract::checkpoint;
use bitcoin_sig_extract::grpc_sink::{GrpcSink, SubmitStats};
use bitcoin_sig_extract::metrics;
use bitcoin_sig_extract::orphan_sink::OrphanSink;
use bitcoin_sig_extract::resume::{resolve_resume, ResumeDecision, ResumeMode};
use bitcoin_sig_extract::rpc::RpcClient;
use bitcoin_sig_extract::skip_set::SkipSet;
use bitcoin_sig_extract::submit_pool::PooledSink;
use bitcoin_sig_extract::submit_sink::SubmitSink;
use bitcoin_sig_extract::utxo::UtxoSet;
use bitcoin_sig_extract::{run_loop, LoopConfig};
use extractor_common::reorg::RingBuffer;

#[derive(Parser, Debug)]
#[command(
    name = "bitcoin_sig_extract",
    about = "Full-chain Bitcoin signature extractor (streams to bn api IngestService)"
)]
struct Args {
    /// bitcoind JSON-RPC URL. Accepts embedded basic-auth,
    /// e.g. `http://user:pass@host:8332`. REST uses the same host:port
    /// (basic-auth stripped).
    #[arg(long)]
    rpc_url: String,

    /// gRPC endpoint of `bn api`, e.g. `http://localhost:50051`. Required.
    #[arg(long)]
    grpc_endpoint: String,

    /// Chain to extract, recorded as the `bn.sources` string on every
    /// emitted bundle. A validated enum over the supported fork table:
    /// `bitcoin`, `litecoin`, `dogecoin`, `bitcoin-cash`,
    /// `bitcoin-sv`, `bitcoin-gold`. Required — an unknown value is a loud
    /// startup error, not a default. The operator must `bn register-source
    /// --name <source> --normalized` before starting the scanner;
    /// the `SIGHASH_FORKID` fork id and fork height are intrinsic to the
    /// chain (see [`ChainParams`]), never operator inputs.
    #[arg(long, value_enum)]
    source: Source,

    /// gRPC connect-timeout for the initial dial, in seconds.
    #[arg(long, default_value_t = 10)]
    grpc_connect_timeout_secs: u64,

    /// Maximum wall-clock seconds the gRPC sink may spend on a single
    /// per-block `SubmitStream` call before erroring out. Bounded so a
    /// stuck stream doesn't hang the whole scanner indefinitely.
    /// Default 60s is generous for a single-block submit (which is
    /// typically tens of milliseconds end-to-end on a local network).
    #[arg(long, default_value_t = 60)]
    grpc_submit_timeout_secs: u64,

    /// Blocks between UTXO checkpoint snapshots. Smaller = less repeated
    /// work on resume, more I/O cost; larger = the opposite.
    #[arg(long, default_value_t = 10_000)]
    checkpoint_every: u32,

    /// Resume policy. See [`ResumeMode`].
    #[arg(long, value_enum, default_value_t = ResumeMode::Auto)]
    resume: ResumeMode,

    /// Output directory. Holds the UTXO checkpoint, the progress file, and
    /// the orphan JSONL.
    #[arg(long, default_value = "./out")]
    output_dir: PathBuf,

    /// First block height (inclusive). Default 0 (genesis). Ignored on
    /// resume — the checkpoint wins.
    #[arg(long, default_value_t = 0)]
    start_height: u32,

    /// Last block height (inclusive). Default: RPC tip.
    #[arg(long)]
    end_height: Option<u32>,

    /// Block-fetch chunk size — controls the REST parallelism. Larger =
    /// more memory buffered, better REST parallelism. 256 × ~1.5 MB/block
    /// ≈ 400 MB.
    #[arg(long, default_value_t = 256)]
    batch_size: usize,

    /// Seconds to sleep at the tip before re-polling bitcoind for new
    /// blocks. Bitcoin targets one block per ~600 s, so 30 s bounds
    /// tip-detection latency to ≤30 s (negligible against the 10-minute
    /// cadence) while costing only ~2 idle `getblockchaininfo` RPCs per
    /// minute. Ignored when `--end-height` is set (that's a finite run
    /// that exits at the end, never sleeping). The perpetual loop is
    /// interruptible by SIGINT within ~100 ms regardless of this value.
    #[arg(long, default_value_t = 30)]
    poll_interval_secs: u64,

    /// Reorg ring-buffer depth K: the number of recent
    /// `(height, block_hash)` entries kept so each polling cycle can
    /// hash-only re-check them and re-extract the canonical replacement on
    /// a divergence. The default of 100 (coinbase maturity) comfortably
    /// exceeds any realistic bitcoin reorg — routine reorgs are 1–2 blocks
    /// and even the deepest mainnet reorg on record (~24 blocks) sits well
    /// below it — while the buffer stays tiny (~3.6 KB serialised). Raise
    /// it only for a fork with a deeper reorg model. Persisted inline in
    /// progress.json and reused across restarts.
    #[arg(long, default_value_t = bitcoin_sig_extract::progress::BITCOIN_DEFAULT_REORG_WINDOW)]
    reorg_window: usize,

    /// `host:port` to serve Prometheus `/metrics` on — e.g. `0.0.0.0:9100`.
    /// Empty/unset = off (the same `BN_METRICS_ADDR` convention as the other bn
    /// binaries). Bind is fail-loud at startup — a bad/taken address crashes
    /// before extraction begins rather than silently dropping the extractor's
    /// series out of Grafana. Surfaces keys/s
    /// (`rate(bitcoin_extractor_bundles_submitted_total[5m])`) and sigs/s
    /// (`rate(bitcoin_extractor_signatures_submitted_total[5m])`) on the
    /// Extractors dashboard.
    #[arg(long, env = "BN_METRICS_ADDR")]
    metrics_addr: Option<String>,

    /// Optional skip-set file (built by `bn build-skip-set`): the exact
    /// set of already-ingested signature identities. When given, a signature
    /// already in the corpus is DROPPED before the gRPC sink, so a full 0→tip
    /// re-scan stops re-paying a per-bundle ingest dedup no-op on the ~2.24e9
    /// already-stored signatures. Omit to submit every attributed signature
    /// (the ingest worker still dedups structurally — the skip-set
    /// only removes that redundant work at the source). A missing/corrupt file
    /// fails loud at startup rather than silently running unfiltered.
    #[arg(long)]
    skip_set: Option<PathBuf>,

    /// Cap the Bundles submitted to bn-api per second — one token per per-key
    /// Bundle (= one sig.ingest publish). A flood safety valve for a bulk backfill
    /// so a producer can't outrun the ingest worker's drain rate; it only delays the
    /// submit workers' sends, never which signatures are emitted, their order, or
    /// any per-key cap. GLOBAL per process (paces each block's submit; empty blocks
    /// cost 0 tokens and never sleep). Omit for uncapped. Must be > 0.
    /// Cap ONLY the producer running a bulk backfill; leave live tip-followers
    /// uncapped. Size it ABOVE the ingest worker's saturated drain rate, never below
    /// (that throttles a healthy fleet — scale ingest instead). See docs.
    #[arg(long, env = "BN_EXTRACTOR_MAX_BUNDLES_PER_SEC")]
    max_bundles_per_sec: Option<f64>,

    /// Number of concurrent submit workers (`crate::submit_pool`). Each runs one
    /// per-block gRPC submit at a time; N of them overlap the submit round-trip
    /// (~170 ms on the live backfill) with the driver's attribution, so the
    /// driver stops idling on the wire. Default 4 (the break-even against the
    /// attribution ceiling; 4–8 gives headroom). The submit is latency-bound and
    /// the server has ample headroom, so this is a speed knob, not a throttle.
    /// Must be > 0. Set to 1 for the old strictly-sequential behaviour.
    #[arg(long, env = "BN_EXTRACTOR_SUBMIT_WORKERS", default_value_t = 4)]
    submit_workers: usize,
}

fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .init();
    let args = Args::parse();

    if let Some(r) = args.max_bundles_per_sec {
        extractor_ratelimit::check_rate(r)
            .map_err(|e| anyhow::anyhow!("--max-bundles-per-sec {e}"))?;
    }

    if args.submit_workers == 0 {
        anyhow::bail!("--submit-workers must be > 0");
    }

    let shared_pot = extractor_ratelimit::shared::SharedPotConfig::from_env()
        .map_err(|e| anyhow::anyhow!("shared pot: {e}"))?;

    std::fs::create_dir_all(&args.output_dir)
        .with_context(|| format!("creating {}", args.output_dir.display()))?;
    let checkpoint_dir = args.output_dir.join(".checkpoint");
    std::fs::create_dir_all(&checkpoint_dir)
        .with_context(|| format!("creating {}", checkpoint_dir.display()))?;
    let checkpoint_path = checkpoint_dir.join("utxo.bin");
    let progress_path = checkpoint_dir.join("progress.json");
    let orphans_path = args.output_dir.join("bitcoin_orphans.jsonl");

    let chain = ChainParams::for_source(args.source);

    let registry = Registry::new();
    let metrics = metrics::Metrics::new(&registry, args.source.as_str())
        .context("register prometheus metrics")?;
    if let Some(addr) = args.metrics_addr.as_deref().filter(|s| !s.is_empty()) {
        let socket_addr: std::net::SocketAddr = addr
            .parse()
            .with_context(|| format!("parse --metrics-addr {addr:?}"))?;
        let std_listener = std::net::TcpListener::bind(socket_addr)
            .with_context(|| format!("bind metrics listener on {socket_addr}"))?;
        std_listener
            .set_nonblocking(true)
            .context("set metrics listener non-blocking")?;
        let registry = registry.clone();
        std::thread::Builder::new()
            .name("metrics-serve".to_string())
            .spawn(move || {
                let rt = match tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                {
                    Ok(rt) => rt,
                    Err(e) => {
                        tracing::error!("failed to build metrics runtime: {e}");
                        return;
                    }
                };
                rt.block_on(async move {
                    let listener = match tokio::net::TcpListener::from_std(std_listener) {
                        Ok(l) => l,
                        Err(e) => {
                            tracing::error!("failed to adopt metrics listener: {e}");
                            return;
                        }
                    };
                    if let Err(e) = extractor_common::metrics::serve(listener, registry).await {
                        tracing::error!(error = %e, "metrics listener exited");
                    }
                });
            })
            .context("spawn metrics serve thread")?;
        info!(metrics_addr = %socket_addr, "metrics listener started");
    }

    let skip_set: Option<Arc<SkipSet>> = match &args.skip_set {
        Some(path) => {
            let set =
                SkipSet::load(path).with_context(|| format!("load skip-set {}", path.display()))?;
            info!(
                "skip-set: loaded {} signature identities from {}",
                set.len(),
                path.display()
            );
            Some(Arc::new(set))
        }
        None => None,
    };

    let stats = Arc::new(SubmitStats::default());
    let shared_limiter = args
        .max_bundles_per_sec
        .map(|r| Arc::new(Mutex::new(extractor_ratelimit::Pacer::new(r))));
    let mut sinks: Vec<Box<dyn SubmitSink + Send>> = Vec::with_capacity(args.submit_workers);
    for _ in 0..args.submit_workers {
        let mut sink = GrpcSink::connect(
            &args.grpc_endpoint,
            args.source.as_str(),
            Duration::from_secs(args.grpc_connect_timeout_secs),
            skip_set.clone(),
            Arc::clone(&stats),
            metrics.bundles_submitted_total.clone(),
        )
        .with_context(|| format!("connect gRPC sink {}", args.grpc_endpoint))?;
        if let Some(l) = &shared_limiter {
            sink.set_rate_limit(Arc::clone(l));
        }
        if let Some(cfg) = &shared_pot {
            let store = extractor_ratelimit::shared::RedisStore::new(&cfg.url)
                .map_err(|e| anyhow::anyhow!("shared pot: {e}"))?;
            sink.set_shared_pot(extractor_ratelimit::shared::SharedPacer::new(
                store,
                extractor_ratelimit::shared::RealTimer::new(),
                cfg.fail_mode,
                metrics.shared_pot_sink(),
            ));
        }
        sinks.push(Box::new(sink));
    }
    info!(
        "gRPC: connected {} submit worker(s) to {} source={} max_bundles_per_sec={:?} shared_pot={:?}",
        args.submit_workers,
        args.grpc_endpoint,
        args.source.as_str(),
        args.max_bundles_per_sec,
        shared_pot.as_ref().map(|c| (c.url.as_str(), c.fail_mode)),
    );
    let mut pool = PooledSink::spawn(sinks);

    let rpc = Arc::new(RpcClient::new(&args.rpc_url)?);
    let tip = rpc.tip_height()?;

    let utxo = Arc::new(UtxoSet::with_capacity(if args.start_height == 0 {
        200_000_000
    } else {
        1_000_000
    }));
    let mut start_height = args.start_height;

    let mut reorg_buffer = RingBuffer::new(args.reorg_window);

    match resolve_resume(args.resume, &progress_path, &checkpoint_path, &orphans_path)? {
        ResumeDecision::Fresh => {
            info!("starting fresh (resume={:?})", args.resume);
        }
        ResumeDecision::ResumeAt {
            start,
            last_checkpointed,
        } => {
            let t0 = Instant::now();
            let loaded = checkpoint::load(&utxo, &checkpoint_path)?;
            info!(
                "resume: loaded {} UTXOs from {} in {:.1}s",
                loaded,
                checkpoint_path.display(),
                t0.elapsed().as_secs_f64(),
            );
            start_height = start;
            info!(
                "resume: starting at {} (last_checkpointed={})",
                start_height, last_checkpointed,
            );

            let p = bitcoin_sig_extract::progress::load_optional(&progress_path)?
                .context("resume: progress.json vanished between resolve and reload")?;
            if !p.reorg_buffer.is_empty() {
                info!(
                    "resume: reorg buffer holds {} entries (heights {:?}..={:?})",
                    p.reorg_buffer.len(),
                    p.reorg_buffer.lowest(),
                    p.reorg_buffer.highest(),
                );
                reorg_buffer = p.reorg_buffer;
            }
        }
    }

    let mut orphan_sink = OrphanSink::open(&orphans_path)
        .with_context(|| format!("open {}", orphans_path.display()))?;

    if let Some(end) = args.end_height {
        if start_height > end {
            info!("nothing to do: start_height {start_height} > end_height {end}");
            return Ok(());
        }
    }

    let shutdown = Arc::new(AtomicBool::new(false));
    let signal_shutdown = shutdown.clone();
    std::thread::Builder::new()
        .name("sigint-watch".to_string())
        .spawn(move || {
            let rt = match tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
            {
                Ok(rt) => rt,
                Err(e) => {
                    tracing::error!("failed to build SIGINT runtime: {e}");
                    return;
                }
            };
            rt.block_on(async {
                match tokio::signal::ctrl_c().await {
                    Ok(()) => {
                        tracing::info!("SIGINT received — requesting graceful shutdown");
                        signal_shutdown.store(true, Ordering::SeqCst);
                    }
                    Err(e) => tracing::error!("SIGINT handler install failed: {e}"),
                }
            });
        })
        .context("spawn SIGINT watch thread")?;

    let config = LoopConfig {
        start_height,
        end_height: args.end_height,
        batch_size: args.batch_size,
        checkpoint_every: args.checkpoint_every,
        poll_interval: Duration::from_secs(args.poll_interval_secs),
        submit_deadline: Duration::from_secs(args.grpc_submit_timeout_secs),
    };
    info!(
        "tip-follow loop: start={} end={:?} tip={} poll={}s batch={} ckpt_every={}",
        start_height,
        args.end_height,
        tip,
        args.poll_interval_secs,
        args.batch_size,
        args.checkpoint_every,
    );

    run_loop(
        rpc.as_ref(),
        &mut pool,
        &utxo,
        &mut orphan_sink,
        &chain,
        &checkpoint_path,
        &progress_path,
        &config,
        reorg_buffer,
        &shutdown,
        &metrics,
    )?;

    pool.shutdown().context("shut down submit pool")?;

    info!(
        skip_set_dropped = stats.skipped.load(Ordering::Relaxed),
        submitted = stats.emitted.load(Ordering::Relaxed),
        "skip-set: filter summary",
    );

    let counters: HashMap<_, _> = orphan_sink.counters().snapshot().into_iter().collect();
    info!(
        "exiting: orphans={} (missing_prevout={}, no_candidate_verified={}, \
         bad_der={}, other={})",
        counters.get("total").copied().unwrap_or(0),
        counters.get("missing_prevout").copied().unwrap_or(0),
        counters.get("no_candidate_verified").copied().unwrap_or(0),
        counters.get("bad_der").copied().unwrap_or(0),
        counters.get("other").copied().unwrap_or(0),
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::Args;
    use clap::Parser;

    const REQUIRED: [&str; 7] = [
        "bitcoin_sig_extract",
        "--rpc-url",
        "http://rpc",
        "--grpc-endpoint",
        "http://api",
        "--source",
        "bitcoin",
    ];

    #[test]
    fn max_bundles_per_sec_parses_flag_absent_and_env() {
        let args = Args::try_parse_from(
            REQUIRED
                .iter()
                .copied()
                .chain(["--max-bundles-per-sec", "5.0"]),
        )
        .expect("a valid --max-bundles-per-sec parses");
        assert_eq!(args.max_bundles_per_sec, Some(5.0));

        let args = Args::try_parse_from(REQUIRED).expect("omitting the flag parses");
        assert_eq!(args.max_bundles_per_sec, None);

        std::env::set_var("BN_EXTRACTOR_MAX_BUNDLES_PER_SEC", "12.5");
        let args = Args::try_parse_from(REQUIRED).expect("env-provided value parses");
        assert_eq!(args.max_bundles_per_sec, Some(12.5));
        std::env::remove_var("BN_EXTRACTOR_MAX_BUNDLES_PER_SEC");
    }
}
