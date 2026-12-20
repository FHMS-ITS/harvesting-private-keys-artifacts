use std::path::PathBuf;
use std::time::Duration;

use anyhow::{Context, Result};
use clap::Parser;
use prometheus::Registry;

use cardano_extractor::{
    block, metrics,
    progress::{self, ResumeMode},
    source::{N2nBlockSource, RawBlock},
};
use extractor_common::heartbeat;
use extractor_common::submit_sink::GrpcSubmitSink;

const SOURCE: &str = "cardano";

const SOURCE_SUBMISSION_PREFIX: &str = "cardano-ext-";

const MAINNET_MAGIC: u64 = 764_824_073;

const HEARTBEAT_INTERVAL: Duration = Duration::from_secs(30);

/// Streaming Cardano Ed25519 signature extractor. Reads immutable blocks from a
/// Cardano node over the node-to-node mini-protocols and submits every verified
/// Ed25519 signature (transaction witnesses across all eras, block-header
/// operational-certificate and KES-leaf signatures) to `bn api` via gRPC
/// `SubmitStream`. See docs/extractors/cardano.md for the full design.
#[derive(Debug, Parser)]
#[command(name = "cardano-extractor", about = "Cardano Ed25519 signature extractor", long_about = None)]
struct Cli {
    /// Cardano node node-to-node (n2n) address, e.g. `127.0.0.1:3001`. Required.
    #[arg(long, env = "BN_EXTRACTOR_CARDANO_NODE_ADDR")]
    node_addr: String,

    /// `bn api` gRPC endpoint to submit Bundles to. Required.
    #[arg(long, env = "BN_API_URL")]
    bn_api_url: String,

    /// Working directory for progress.json.
    #[arg(long, env = "BN_EXTRACTOR_STATE_DIR", default_value = "./progress")]
    state_dir: PathBuf,

    /// `--resume` mode.
    #[arg(long, value_enum, default_value_t = ResumeMode::Auto)]
    resume: ResumeMode,

    /// Explicit resume anchor `"<slot>:<hash_hex>"` (blake2b-256, 32 bytes) —
    /// overrides the anchor `--resume` resolved. The anchor is **exclusive**: the
    /// walk resumes at the block *after* it, so point it at the last
    /// already-ingested block, at or below the true stop — overlap is dedup'd, a
    /// point *above* it leaves a permanent gap. (Inverse of ethereum's
    /// target-inclusive `--start-block`.) n2n is point-addressed, so derive the
    /// `(slot, hash)` for a target block height from a Cardano explorer (e.g.
    /// Koios); the node's `find_intersect` validates it (fail-loud if it is not on
    /// the chain). Use it to skip an already-ingested prefix.
    #[arg(long, env = "BN_EXTRACTOR_CARDANO_START_POINT")]
    start_point: Option<String>,

    /// Cardano network `protocolMagic`. Defaults to mainnet.
    #[arg(long, env = "BN_EXTRACTOR_CARDANO_MAGIC", default_value_t = MAINNET_MAGIC)]
    network_magic: u64,

    /// Blocks to stay behind the node's tip. Default `0`: extract every block up
    /// to the tip, including volatile ones near the head. A block that later
    /// reorgs still contains real signatures (valid nonce data), and we want them
    /// all — like the ethereum/bitcoin extractors, which do not lag either.
    /// Resume needs no reorg handling: the checkpoint anchor is many blocks deep
    /// (`--checkpoint-every`), far beyond any realistic Cardano reorg, so it
    /// always re-intersects and just re-fetches the overlap (dedup'd). Set `> 0`
    /// only to deliberately skip the volatile head (the old `k = 2160`).
    #[arg(long, env = "BN_EXTRACTOR_CARDANO_IMMUTABLE_LAG", default_value_t = 0)]
    immutable_lag: u64,

    /// Slots between progress.json flushes. The in-memory watermark advances
    /// per server-ack; the on-disk progress is the resume anchor.
    #[arg(long, env = "BN_EXTRACTOR_CHECKPOINT_EVERY", default_value_t = 100, value_parser = clap::value_parser!(u64).range(1..))]
    checkpoint_every: u64,

    /// Per-call gRPC SubmitStream timeout, in seconds.
    #[arg(long, env = "BN_EXTRACTOR_SUBMIT_TIMEOUT_SECS", default_value_t = 30)]
    submit_timeout_secs: u64,

    /// Poll-loop pause between catch-up passes once the immutable frontier is
    /// reached (ignored with `--once`).
    #[arg(long, env = "BN_EXTRACTOR_POLL_INTERVAL_SECS", default_value_t = 20)]
    poll_interval_secs: u64,

    /// Blocks submitted to `bn api` concurrently. Each block is one
    /// `SubmitStream`; running several in parallel overlaps their broker-confirm
    /// round-trips (the dominant per-block cost) instead of the fetch loop
    /// stalling on each ack. 1 is fully serial.
    #[arg(long, env = "BN_EXTRACTOR_SUBMIT_CONCURRENCY", default_value_t = 16, value_parser = clap::value_parser!(u64).range(1..))]
    submit_concurrency: u64,

    /// Stop emitting new signatures for a pubkey once this many have been sent
    /// this process. Omit for uncapped (the default — the research corpus wants
    /// the full count × bias frontier).
    #[arg(long, env = "BN_EXTRACTOR_MAX_SIGS_PER_KEY")]
    max_sigs_per_key: Option<u64>,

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

    /// Do a single catch-up pass to the current immutable frontier and exit,
    /// rather than polling forever for newly-settled blocks.
    #[arg(long)]
    once: bool,

    /// `host:port` to serve Prometheus `/metrics` on — e.g. `0.0.0.0:9100` as a
    /// compose service (unpublished, scraped in-network) or `127.0.0.1:9100` on a
    /// shared host. Unset (the default) runs no listener, so a bare-process run is
    /// unaffected. Exposes the `cardano_extractor_*` counters so Grafana can graph
    /// keys/s (`rate(cardano_extractor_bundles_submitted_total[5m])`) and sigs/s
    /// (`sum(rate(cardano_extractor_sigs_extracted_total[5m]))`). Bind is fail-loud at
    /// startup; the same env var (`BN_METRICS_ADDR`) the other bn binaries use.
    #[arg(long, env = "BN_METRICS_ADDR")]
    metrics_addr: Option<String>,
}

fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .init();
    let cli = Cli::parse();

    if let Some(rate) = cli.max_bundles_per_sec {
        extractor_ratelimit::check_rate(rate)
            .map_err(|e| anyhow::anyhow!("--max-bundles-per-sec {e}"))?;
    }

    let shared_pot = extractor_ratelimit::shared::SharedPotConfig::from_env()
        .map_err(|e| anyhow::anyhow!("shared pot: {e}"))?;

    if cli.network_magic != MAINNET_MAGIC {
        tracing::warn!(
            network_magic = cli.network_magic,
            "non-mainnet magic: KES parameters and immutable-lag k are mainnet-tuned; \
             KES-leaf extraction will fail-loud unless this network shares them"
        );
    }

    let progress_path = cli.state_dir.join(SOURCE).join("progress.json");
    let mut progress = progress::resolve(cli.resume, &progress_path)
        .with_context(|| format!("resolve progress at {}", progress_path.display()))?;
    progress::apply_start_point(&mut progress, cli.start_point.as_deref())
        .with_context(|| format!("apply --start-point {:?}", cli.start_point))?;

    let registry = Registry::new();
    let metrics = metrics::Metrics::new(&registry).context("register metrics")?;

    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .context("build tokio runtime")?;
    let handle = runtime.handle().clone();

    if let Some(addr) = cli.metrics_addr.as_deref().filter(|s| !s.is_empty()) {
        let socket_addr: std::net::SocketAddr = addr
            .parse()
            .with_context(|| format!("parse --metrics-addr {addr:?}"))?;
        let listener = runtime
            .block_on(tokio::net::TcpListener::bind(socket_addr))
            .with_context(|| format!("bind metrics listener on {socket_addr}"))?;
        let registry = registry.clone();
        runtime.spawn(async move {
            if let Err(e) = extractor_common::metrics::serve(listener, registry).await {
                tracing::error!(error = %e, "metrics listener exited");
            }
        });
        tracing::info!(metrics_addr = %socket_addr, "metrics listener started");
    }

    let source = N2nBlockSource::new(
        cli.node_addr.clone(),
        cli.network_magic,
        cli.immutable_lag,
        handle.clone(),
    );
    let sink = runtime
        .block_on(GrpcSubmitSink::connect(
            &cli.bn_api_url,
            Duration::from_secs(cli.submit_timeout_secs),
            handle,
            SOURCE_SUBMISSION_PREFIX,
        ))
        .map_err(anyhow::Error::msg)
        .with_context(|| format!("connect to bn api at {}", cli.bn_api_url))?;

    tracing::info!(
        node_addr = %cli.node_addr,
        bn_api_url = %cli.bn_api_url,
        network_magic = cli.network_magic,
        immutable_lag = cli.immutable_lag,
        checkpoint_every = cli.checkpoint_every,
        submit_concurrency = cli.submit_concurrency,
        max_sigs_per_key = ?cli.max_sigs_per_key,
        max_bundles_per_sec = ?cli.max_bundles_per_sec,
        shared_pot_url = ?shared_pot.as_ref().map(|c| c.url.as_str()),
        shared_pot_fail_mode = ?shared_pot.as_ref().map(|c| c.fail_mode),
        once = cli.once,
        start_point = ?cli.start_point,
        metrics_addr = ?cli.metrics_addr,
        last_extracted_slot = progress.last_extracted_slot,
        "cardano-extractor starting",
    );

    let mut key_counter = extractor_common::keycount::PerKeyCounter::default();

    let progress_state = std::sync::Arc::new(heartbeat::ProgressState::new());
    heartbeat::spawn(std::sync::Arc::clone(&progress_state), HEARTBEAT_INTERVAL)
        .context("spawn progress heartbeat thread")?;

    loop {
        let extract = |rb: &RawBlock| {
            block::extract_block(
                SOURCE,
                rb.slot,
                &rb.hash,
                &rb.bytes,
                cli.network_magic,
                &metrics,
                cli.max_sigs_per_key,
                &mut key_counter,
            )
        };

        cardano_extractor::run(
            &source,
            extract,
            &sink,
            &mut progress,
            &progress_path,
            cli.checkpoint_every,
            &progress_state,
            cli.submit_concurrency as usize,
            &metrics,
            cli.max_bundles_per_sec,
            shared_pot.as_ref(),
        )
        .context("run")?;

        if cli.once {
            tracing::info!(
                last_extracted_slot = progress.last_extracted_slot,
                "reached the immutable frontier (--once) — exiting"
            );
            return Ok(());
        }

        std::thread::sleep(Duration::from_secs(cli.poll_interval_secs));
    }
}

#[cfg(test)]
mod tests {
    use super::Cli;
    use clap::Parser;

    const BASE: [&str; 5] = [
        "cardano-extractor",
        "--node-addr",
        "127.0.0.1:3001",
        "--bn-api-url",
        "http://localhost:50051",
    ];

    #[test]
    fn max_bundles_per_sec_flag() {
        let cli = Cli::try_parse_from(BASE.iter().copied().chain(["--max-bundles-per-sec", "5.0"]))
            .expect("flag value parses");
        assert_eq!(cli.max_bundles_per_sec, Some(5.0));

        std::env::remove_var("BN_EXTRACTOR_MAX_BUNDLES_PER_SEC");
        let cli = Cli::try_parse_from(BASE).expect("no flag parses");
        assert_eq!(cli.max_bundles_per_sec, None);

        std::env::set_var("BN_EXTRACTOR_MAX_BUNDLES_PER_SEC", "12.5");
        let cli = Cli::try_parse_from(BASE).expect("env value parses");
        assert_eq!(cli.max_bundles_per_sec, Some(12.5));
        std::env::remove_var("BN_EXTRACTOR_MAX_BUNDLES_PER_SEC");
    }
}
