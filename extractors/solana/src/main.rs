use std::path::PathBuf;
use std::time::Duration;

use anyhow::{anyhow, bail, Context, Result};
use clap::Parser;
use prometheus::Registry;
use solana_extractor::{
    heartbeat, metrics,
    progress::{self, ResumeMode},
    sampling::{self, PerKeyCounter},
    source::GrpcOldFaithfulSource,
    submit_sink::GrpcSubmitSink,
};

const SOURCE: &str = "solana";

const HEARTBEAT_INTERVAL: Duration = Duration::from_secs(30);

/// Streaming-only Rust extractor for Solana. Submits every attributed
/// Ed25519 signature (outer tx signers, including votes, plus
/// Ed25519-precompile-verified entries) to `bn api` via gRPC `SubmitStream`,
/// sourced exclusively from Old Faithful's hosted gRPC archive. See
/// docs/extractors/solana.md for the full design.
#[derive(Debug, Parser)]
#[command(
    name = "solana-extractor",
    about = "Solana Ed25519 signature extractor",
    long_about = None
)]
struct Cli {
    /// Old Faithful gRPC endpoint — either a Triton-issued customer hostname
    /// (there is no anonymous public endpoint) or, the production default,
    /// a local `faithful-cli rpc` instance serving one self-hosted epoch at
    /// a time (see
    /// docs/extractors/solana.md#data-source-self-hosted-old-faithful-one-epoch-at-a-time
    /// and the production runbook further down that doc). Required.
    #[arg(long, env = "BN_EXTRACTOR_OLD_FAITHFUL_URL")]
    old_faithful_url: String,

    /// `bn api` gRPC endpoint to submit Bundles to. Required.
    #[arg(long, env = "BN_API_URL")]
    bn_api_url: String,

    /// Working directory for progress.json.
    #[arg(long, env = "BN_EXTRACTOR_STATE_DIR", default_value = "./progress")]
    state_dir: PathBuf,

    /// `--resume` mode.
    #[arg(long, value_enum, default_value_t = ResumeMode::Auto)]
    resume: ResumeMode,

    /// Slots between progress.json flushes. The in-memory cursor advances
    /// per server-ack; the on-disk progress is the resume anchor.
    #[arg(long, env = "BN_EXTRACTOR_CHECKPOINT_EVERY", default_value_t = 16, value_parser = clap::value_parser!(u64).range(1..))]
    checkpoint_every: u64,

    /// Per-call gRPC SubmitStream timeout, in seconds.
    #[arg(long, env = "BN_EXTRACTOR_SUBMIT_TIMEOUT_SECS", default_value_t = 30)]
    submit_timeout_secs: u64,

    /// Poll-loop pause between catch-up passes when nothing new is
    /// available (or after a `--max-epoch`-bounded pass, if not exiting).
    #[arg(long, env = "BN_EXTRACTOR_POLL_INTERVAL_SECS", default_value_t = 2)]
    poll_interval_secs: u64,

    /// Lower bound (inclusive) on which epochs to process. Omit for no
    /// lower bound.
    #[arg(long, env = "BN_EXTRACTOR_MIN_EPOCH")]
    min_epoch: Option<u64>,

    /// Upper bound (inclusive) on which epochs to process. Setting this
    /// makes the process exit once reached, rather than polling forever.
    #[arg(long, env = "BN_EXTRACTOR_MAX_EPOCH")]
    max_epoch: Option<u64>,

    /// Process every Nth epoch within `[--min-epoch, --max-epoch]`. Default
    /// 1 processes every epoch.
    #[arg(long, env = "BN_EXTRACTOR_STRIDE", default_value_t = 1, value_parser = clap::value_parser!(u64).range(1..))]
    stride: u64,

    /// Stop emitting new signatures for a pubkey once this many have been
    /// sent this process. Omit for uncapped.
    #[arg(long, env = "BN_EXTRACTOR_MAX_SIGS_PER_KEY")]
    max_sigs_per_key: Option<u64>,

    /// Number of slots submitted to `bn api` concurrently. Each slot is one
    /// `SubmitStream`; running several in parallel overlaps their broker
    /// confirm round-trips (the dominant per-slot cost), instead of the fetch
    /// loop stalling on each ack. 1 is fully serial (the prior behaviour).
    #[arg(long, env = "BN_EXTRACTOR_SUBMIT_CONCURRENCY", default_value_t = 16, value_parser = clap::value_parser!(u64).range(1..))]
    submit_concurrency: u64,

    /// Cap the signatures submitted to `bn api` per second, so a bulk historical
    /// backfill can't pile onto `sig.ingest` faster than the ingest worker
    /// drains it — the same static ceiling `bn backfill --rate` gives msgpack
    /// replay. This is a GLOBAL rate across the whole process, NOT per stream:
    /// it paces the single fetch thread before it hands slots to the
    /// `--submit-concurrency` pool, so the two do not multiply — concurrency
    /// only overlaps confirm latency for work that has already cleared the cap.
    /// Never changes which signatures are emitted. Omit for uncapped; must be
    /// > 0 when set.
    #[arg(long, env = "BN_EXTRACTOR_MAX_SIGS_PER_SEC")]
    max_sigs_per_sec: Option<f64>,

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

    /// `host:port` to serve Prometheus `/metrics` on — e.g. `0.0.0.0:9100` as a
    /// compose service (unpublished, scraped in-network) or `127.0.0.1:9100` on a
    /// shared host. Unset (the default) runs no listener, so a bare-process run is
    /// unaffected. Exposes the `solana_extractor_*` counters so Grafana can graph
    /// the precompile-skip/verify-failure rates and the shared-pot state. Bind is
    /// fail-loud at startup; the same env var (`BN_METRICS_ADDR`) the other bn
    /// binaries use.
    #[arg(long, env = "BN_METRICS_ADDR")]
    metrics_addr: Option<String>,
}

fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .init();
    let cli = Cli::parse();

    if let (Some(min), Some(max)) = (cli.min_epoch, cli.max_epoch) {
        if min > max {
            bail!("--min-epoch ({min}) must be <= --max-epoch ({max})");
        }
    }

    if let Some(rate) = cli.max_sigs_per_sec {
        if !(rate.is_finite() && rate > 0.0) {
            bail!("--max-sigs-per-sec must be finite and > 0, got {rate}");
        }
    }
    if let Some(rate) = cli.max_bundles_per_sec {
        extractor_ratelimit::check_rate(rate).map_err(|e| anyhow!("--max-bundles-per-sec {e}"))?;
    }

    let shared_pot = extractor_ratelimit::shared::SharedPotConfig::from_env()
        .map_err(|e| anyhow!("shared pot: {e}"))?;

    let progress_path = cli.state_dir.join(SOURCE).join("progress.json");
    let mut progress = progress::resolve(cli.resume, &progress_path)
        .with_context(|| format!("resolve progress at {}", progress_path.display()))?;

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

    let source = runtime
        .block_on(GrpcOldFaithfulSource::connect(
            &cli.old_faithful_url,
            handle.clone(),
        ))
        .with_context(|| format!("connect to Old Faithful at {}", cli.old_faithful_url))?;
    let sink = runtime
        .block_on(GrpcSubmitSink::connect(
            &cli.bn_api_url,
            Duration::from_secs(cli.submit_timeout_secs),
            handle,
            "solana-ext-",
        ))
        .map_err(anyhow::Error::msg)
        .with_context(|| format!("connect to bn api at {}", cli.bn_api_url))?;

    tracing::info!(
        old_faithful_url = %cli.old_faithful_url,
        bn_api_url = %cli.bn_api_url,
        min_epoch = ?cli.min_epoch,
        max_epoch = ?cli.max_epoch,
        stride = cli.stride,
        max_sigs_per_key = ?cli.max_sigs_per_key,
        checkpoint_every = cli.checkpoint_every,
        submit_concurrency = cli.submit_concurrency,
        max_sigs_per_sec = ?cli.max_sigs_per_sec,
        max_bundles_per_sec = ?cli.max_bundles_per_sec,
        shared_pot_url = ?shared_pot.as_ref().map(|c| c.url.as_str()),
        shared_pot_fail_mode = ?shared_pot.as_ref().map(|c| c.fail_mode),
        metrics_addr = ?cli.metrics_addr,
        last_extracted_slot = progress.last_extracted_slot,
        "solana-extractor starting",
    );

    let mut key_counter = PerKeyCounter::default();

    let progress_state = std::sync::Arc::new(heartbeat::ProgressState::<heartbeat::Epoch>::new());
    heartbeat::spawn(std::sync::Arc::clone(&progress_state), HEARTBEAT_INTERVAL)
        .context("spawn progress heartbeat thread")?;

    loop {
        solana_extractor::run(
            &source,
            &sink,
            &metrics,
            SOURCE,
            &mut progress,
            &progress_path,
            cli.checkpoint_every,
            cli.min_epoch,
            cli.max_epoch,
            cli.stride,
            cli.max_sigs_per_key,
            &mut key_counter,
            &progress_state,
            cli.submit_concurrency as usize,
            cli.max_sigs_per_sec,
            cli.max_bundles_per_sec,
            shared_pot.as_ref(),
        )
        .context("run")?;

        if let Some(max_epoch) = cli.max_epoch {
            if sampling::slot_to_epoch(progress.last_extracted_slot) >= max_epoch {
                tracing::info!(
                    last_extracted_slot = progress.last_extracted_slot,
                    "reached --max-epoch — exiting"
                );
                return Ok(());
            }
        }

        std::thread::sleep(Duration::from_secs(cli.poll_interval_secs));
    }
}

#[cfg(test)]
mod tests {
    use super::Cli;
    use clap::Parser;

    const REQUIRED: [&str; 5] = [
        "solana-extractor",
        "--old-faithful-url",
        "http://of",
        "--bn-api-url",
        "http://api",
    ];

    #[test]
    fn max_bundles_per_sec_parses_flag_absent_and_env() {
        let cli = Cli::try_parse_from(
            REQUIRED
                .iter()
                .copied()
                .chain(["--max-bundles-per-sec", "5.0"]),
        )
        .expect("a valid --max-bundles-per-sec parses");
        assert_eq!(cli.max_bundles_per_sec, Some(5.0));

        std::env::remove_var("BN_EXTRACTOR_MAX_BUNDLES_PER_SEC");
        let cli = Cli::try_parse_from(REQUIRED).expect("omitting the flag parses");
        assert_eq!(cli.max_bundles_per_sec, None);

        std::env::set_var("BN_EXTRACTOR_MAX_BUNDLES_PER_SEC", "12.5");
        let cli = Cli::try_parse_from(REQUIRED).expect("env-provided value parses");
        assert_eq!(cli.max_bundles_per_sec, Some(12.5));
        std::env::remove_var("BN_EXTRACTOR_MAX_BUNDLES_PER_SEC");
    }
}
