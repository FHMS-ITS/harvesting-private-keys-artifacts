use std::net::SocketAddr;
use std::time::Duration;

use clap::{Args, Parser, Subcommand};
use worker::metrics::{self, Metrics};
use worker::run::{self, WorkerConfig};

#[derive(Parser)]
#[command(name = "attack-worker", about = "Biased-nonce attack worker")]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Consume attack.scheduled, run bundled attempts, publish attack.result.
    Run(RunArgs),
}

/// Connection + tuning flags for the consume loop. Every connection field is
/// required from the CLI or its env var — no in-binary defaults, so the deploy
/// manifest carries the actual choice. Signatures arrive embedded in the
/// `AttackJob` (the schedule-dispatch worker snapshots the N-oldest, scope-correct
/// set at publish time) and params ride the job inline, so the worker is fully fetchless: it
/// needs only AMQP (the work queue) — no PostgreSQL connection.
#[derive(Args)]
struct RunArgs {
    #[arg(long, env = "BN_AMQP_URL")]
    amqp_url: String,
    #[arg(long, default_value_t = 1000)]
    transient_backoff_ms: u64,
    /// Per-DELIVERY dispatch timeout in milliseconds: the whole AttackJobBatch shares
    /// this budget, each job awaited under its remaining slice. On an overrun the worker publishes
    /// the batch's completed results plus the timed-out job's attributed OUTCOME_ERROR (the not-run
    /// tail dropped observably), acks the delivery, then exits the process so the supervisor
    /// restarts it (the `spawn_blocking` FFI reduction cannot be cancelled, so process restart is
    /// the only way to reclaim the orphaned thread). Keep it below the broker's `consumer_timeout`
    /// so OUR timeout fires first.
    ///
    /// The 4-hour default is a CEILING above any healthy delivery, not a tight backstop: a batch
    /// can carry a big windowed job that bundles thousands of reductions run sequentially, and an
    /// earlier 10-minute bound falsely killed such healthy work — discarding all its completed
    /// attempts. The same stopwatch cannot both (a) let a large healthy delivery finish and (b)
    /// reap a genuinely-stuck reduction quickly, so it is sized for (a); it still reaps a
    /// stuck/deadlocked reduction by exiting+restarting, just slowly. The dispatcher's compute
    /// budget (BN_SCHEDULE_BATCH_TARGET_MS) keeps a healthy delivery well under this, so the
    /// deadline only fires on a runaway. A per-ATTEMPT timeout that reaps a stuck reduction fast
    /// WITHOUT penalising large deliveries is the proper fix, deferred to a follow-up (see the
    /// dispatch loop in docs/reference/cli.md). Rejected at 0 (parse_timeout_ms); a documented
    /// signature default is fine here under strict-correctness.
    #[arg(long, env = "BN_DISPATCH_TIMEOUT_MS", default_value_t = 14_400_000, value_parser = parse_timeout_ms)]
    dispatch_timeout_ms: u64,
    /// Max startup jitter in milliseconds. Before connecting, the worker sleeps
    /// a deterministic delay in [0, this] derived from HOSTNAME, so a fleet that
    /// restarts together (`restart: unless-stopped`, e.g. after a broker bounce)
    /// spreads its reconnects instead of stampeding the broker. MUST stay small:
    /// this sleep runs *before* the /metrics listener binds, so any value here is
    /// a window in which a freshly-(re)started worker is unscrapable and counts as
    /// dead in `count(... bn_job_inflight ...)`. A few seconds is enough to
    /// de-correlate reconnects without a visible liveness dip. 0 disables it.
    #[arg(long, env = "BN_STARTUP_JITTER_MS", default_value_t = 3000)]
    startup_jitter_ms: u64,
    /// AMQP per-consumer prefetch (default 2). The worker owns ONE feed shard
    /// (partition-by-worker), so this is the whole in-flight buffer for the
    /// process — no per-shard split. At 1 the worker holds exactly the job it is
    /// reducing and, after acking, waits an ack→deliver round-trip for the next — idle
    /// time that, across a large consumer fleet, starves the broker's delivery below what
    /// the fleet could process. At 2 the broker pre-pushes the next job into the local
    /// buffer, so the strictly-sequential dispatch (one `spawn_blocking` reduction at a
    /// time — this does NOT add concurrency) starts it with no round-trip. The tradeoff is
    /// head-of-line blocking: a job buffered behind a stuck reduction waits out the per-job
    /// dispatch timeout before the reaping process-exit requeues it (redelivered, never
    /// lost). Keep it small (2–3) — a large value hoards jobs the worker's shard-siblings
    /// could drain.
    /// A second-order caveat: the broker's `consumer_timeout` (docker-compose.yaml)
    /// is only ~15 min above `BN_DISPATCH_TIMEOUT_MS`, a margin sized for
    /// prefetch=1 (one in-flight delivery ages ≤ the dispatch timeout). At
    /// prefetch>1 a buffered delivery ages behind the in-flight job too, so two
    /// back-to-back multi-hour jobs (a heavily-reused-key backfill) can trip
    /// `consumer_timeout` first — the broker requeues the buffered job (still no
    /// loss, just wasted recompute). Raise `consumer_timeout` alongside prefetch
    /// if you run such large batches. 0 is rejected — in AMQP it means UNLIMITED
    /// prefetch (buffer the whole queue), never intended. A documented signature
    /// default is fine here.
    #[arg(long, env = "BN_PREFETCH", default_value_t = 2, value_parser = parse_prefetch)]
    prefetch: u16,
    /// Number of shards N each fleet-facing queue is split into. The worker
    /// consumes the ONE feed shard it owns (`hash(HOSTNAME:pid) % N`,
    /// partition-by-worker) and round-robins result publishes across all N result shards
    /// (attack.result[.k]); `--prefetch` is the full per-consumer prefetch (single
    /// consumer, no split). 1 = the pre-sharding single queue. MUST match the fleet-wide N
    /// (schedule-dispatch, bn schedule, result-handler); with partition-by-worker every
    /// shard needs ≥1 live worker across the fleet (N ≪ fleet size — the
    /// bn-queue-consumers-zero alert guards it). 0 is rejected. A documented signature
    /// default of 1 is fine.
    #[arg(long, env = "BN_QUEUE_SHARDS", default_value_t = 1, value_parser = parse_shards)]
    shards: u16,
    /// Bind address for the Prometheus /metrics listener (e.g. 0.0.0.0:9100).
    /// Empty / unset = no listener. No default per strict-correctness.
    #[arg(long, env = "BN_METRICS_ADDR")]
    metrics_addr: Option<String>,
}

fn parse_prefetch(s: &str) -> Result<u16, String> {
    let n: u16 = s
        .parse()
        .map_err(|e| format!("prefetch {s:?} is not a u16: {e}"))?;
    if n < 1 {
        return Err("prefetch must be >= 1 (0 means UNLIMITED in AMQP)".to_string());
    }
    Ok(n)
}

fn parse_timeout_ms(s: &str) -> Result<u64, String> {
    let ms: u64 = s
        .parse()
        .map_err(|e| format!("dispatch timeout {s:?} is not a u64: {e}"))?;
    if ms < 1 {
        return Err(
            "dispatch timeout must be >= 1 ms (0 would time out every delivery)".to_string(),
        );
    }
    Ok(ms)
}

fn parse_shards(s: &str) -> Result<u16, String> {
    let n: u16 = s
        .parse()
        .map_err(|e| format!("shards {s:?} is not a u16: {e}"))?;
    if n < 1 {
        return Err("BN_QUEUE_SHARDS must be >= 1".to_string());
    }
    if n > MAX_SHARDS {
        return Err(format!("BN_QUEUE_SHARDS must be <= {MAX_SHARDS}"));
    }
    Ok(n)
}

const MAX_SHARDS: u16 = 4096;

impl From<&RunArgs> for WorkerConfig {
    fn from(a: &RunArgs) -> WorkerConfig {
        WorkerConfig {
            amqp_url: a.amqp_url.clone(),
            transient_backoff: Duration::from_millis(a.transient_backoff_ms),
            dispatch_timeout: Duration::from_millis(a.dispatch_timeout_ms),
            prefetch: a.prefetch,
            shards: a.shards,
        }
    }
}

const TOKIO_WORKER_THREADS: usize = 2;

const TOKIO_MAX_BLOCKING_THREADS: usize = 4;

fn startup_jitter(hostname: &str, max: Duration) -> Duration {
    let max_ms = max.as_millis() as u64;
    if max_ms == 0 {
        return Duration::ZERO;
    }
    let h = run::fnv1a_64(hostname.as_bytes());
    Duration::from_millis(h % (max_ms + 1))
}

fn main() {
    let cli = Cli::parse();
    let result: Result<(), Box<dyn std::error::Error>> = match cli.command {
        Command::Run(args) => run_blocking(args),
    };
    if let Err(e) = result {
        eprintln!("error: {e}");
        std::process::exit(1);
    }
}

fn run_blocking(args: RunArgs) -> Result<(), Box<dyn std::error::Error>> {
    let hostname = std::env::var("HOSTNAME").unwrap_or_default();
    let jitter = startup_jitter(&hostname, Duration::from_millis(args.startup_jitter_ms));
    if !jitter.is_zero() {
        eprintln!(
            "info: startup jitter {}ms (anti-stampede, from HOSTNAME)",
            jitter.as_millis()
        );
        std::thread::sleep(jitter);
    }
    let cfg: WorkerConfig = (&args).into();
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(TOKIO_WORKER_THREADS)
        .max_blocking_threads(TOKIO_MAX_BLOCKING_THREADS)
        .enable_all()
        .build()?;
    rt.block_on(async move {
        let metrics = build_metrics();
        if let Some(addr) = args.metrics_addr.as_deref().filter(|s| !s.is_empty()) {
            let parsed: SocketAddr = addr
                .parse()
                .map_err(|e| format!("--metrics-addr {addr:?}: {e}"))?;
            let metrics_for_serve = metrics.clone();
            tokio::spawn(async move {
                if let Err(e) = metrics::serve(parsed, metrics_for_serve).await {
                    eprintln!("error: metrics listener exited: {e}");
                }
            });
        }
        run::run(cfg, Some(metrics)).await
    })
}

fn build_metrics() -> std::sync::Arc<Metrics> {
    let version = build_revision();
    let instance = std::env::var("HOSTNAME").unwrap_or_default();
    Metrics::new("attack-worker", &version, &instance)
}

fn build_revision() -> String {
    option_env!("BN_BUILD_REVISION").unwrap_or("").to_string()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    fn parse_run(args: &[&str]) -> Result<RunArgs, clap::Error> {
        match Cli::try_parse_from(args)?.command {
            Command::Run(a) => Ok(a),
        }
    }

    #[test]
    fn parse_prefetch_accepts_positive_rejects_zero_and_junk() {
        assert_eq!(parse_prefetch("1").unwrap(), 1);
        assert_eq!(parse_prefetch("2").unwrap(), 2);
        assert!(
            parse_prefetch("0").is_err(),
            "0 (AMQP unlimited) must reject"
        );
        assert!(parse_prefetch("-1").is_err());
        assert!(parse_prefetch("x").is_err());
    }

    #[test]
    fn parse_timeout_ms_accepts_positive_rejects_zero_and_junk() {
        assert_eq!(parse_timeout_ms("1").unwrap(), 1);
        assert_eq!(parse_timeout_ms("14400000").unwrap(), 14_400_000);
        assert!(
            parse_timeout_ms("0").is_err(),
            "0 ms would time out every delivery on its first job"
        );
        assert!(parse_timeout_ms("x").is_err());
    }

    #[test]
    fn prefetch_defaults_to_two() {
        let saved = std::env::var_os("BN_PREFETCH");
        std::env::remove_var("BN_PREFETCH");
        let parsed = parse_run(&["attack-worker", "run", "--amqp-url", "amqp://x"]);
        match saved {
            Some(v) => std::env::set_var("BN_PREFETCH", v),
            None => std::env::remove_var("BN_PREFETCH"),
        }
        let a = match parsed {
            Ok(a) => a,
            Err(e) => panic!("run with no --prefetch should parse: {e}"),
        };
        assert_eq!(
            a.prefetch, 2,
            "default prefetch is 2 (so 2 = one in-flight + one buffered)"
        );
        assert_eq!(WorkerConfig::from(&a).prefetch, 2);
    }

    #[test]
    fn parse_shards_accepts_positive_rejects_zero_and_junk() {
        assert_eq!(parse_shards("1").unwrap(), 1);
        assert_eq!(parse_shards("4").unwrap(), 4);
        assert!(parse_shards("0").is_err(), "0 shards is meaningless");
        assert!(parse_shards("-1").is_err());
        assert!(parse_shards("x").is_err());
        assert!(parse_shards("").is_err());
    }

    #[test]
    fn parse_shards_matches_go_golden() {
        let path = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../../internal/schedqueue/testdata/shards.json"
        );
        let raw = std::fs::read_to_string(path).expect("read shared golden fixture");
        let fixture: serde_json::Value = serde_json::from_str(&raw).expect("parse golden fixture");
        let cases = fixture["parse"].as_array().expect("parse array");
        for c in cases {
            if !c["present"].as_bool().unwrap() {
                continue;
            }
            let raw_val = c["raw"].as_str().unwrap();
            let got = parse_shards(raw_val);
            if c["ok"].as_bool().unwrap() {
                assert_eq!(
                    got.unwrap(),
                    c["value"].as_u64().unwrap() as u16,
                    "golden parse mismatch for {raw_val:?}"
                );
            } else {
                assert!(
                    got.is_err(),
                    "golden: parse_shards({raw_val:?}) must reject"
                );
            }
        }
    }

    #[test]
    fn shards_defaults_to_one() {
        let saved = std::env::var_os("BN_QUEUE_SHARDS");
        std::env::remove_var("BN_QUEUE_SHARDS");
        let parsed = parse_run(&["attack-worker", "run", "--amqp-url", "amqp://x"]);
        match saved {
            Some(v) => std::env::set_var("BN_QUEUE_SHARDS", v),
            None => std::env::remove_var("BN_QUEUE_SHARDS"),
        }
        let a = parsed.expect("run with no --shards should parse");
        assert_eq!(
            a.shards, 1,
            "default shards must be 1 (pre-sharding topology)"
        );
        assert_eq!(WorkerConfig::from(&a).shards, 1);
    }

    #[test]
    fn shards_flag_flows_into_worker_config() {
        let a = parse_run(&[
            "attack-worker",
            "run",
            "--amqp-url",
            "amqp://x",
            "--shards",
            "4",
        ])
        .unwrap();
        assert_eq!(a.shards, 4);
        assert_eq!(WorkerConfig::from(&a).shards, 4);
    }

    #[test]
    fn prefetch_flag_flows_into_worker_config() {
        let a = parse_run(&[
            "attack-worker",
            "run",
            "--amqp-url",
            "amqp://x",
            "--prefetch",
            "3",
        ])
        .unwrap();
        assert_eq!(a.prefetch, 3);
        assert_eq!(WorkerConfig::from(&a).prefetch, 3);
    }

    #[test]
    fn prefetch_zero_is_rejected_at_the_cli_boundary() {
        let err = match parse_run(&[
            "attack-worker",
            "run",
            "--amqp-url",
            "amqp://x",
            "--prefetch",
            "0",
        ]) {
            Ok(_) => panic!("prefetch 0 must fail parsing"),
            Err(e) => e,
        };
        assert!(
            err.to_string().contains("UNLIMITED"),
            "error should explain why 0 is refused, got: {err}"
        );
    }

    #[test]
    fn startup_jitter_is_deterministic_and_bounded() {
        let max = Duration::from_millis(3_000);
        let a = startup_jitter("attack-worker-7", max);
        let b = startup_jitter("attack-worker-7", max);
        assert_eq!(a, b, "same hostname must yield the same delay");
        assert!(a <= max, "delay {a:?} exceeds max {max:?}");
    }

    #[test]
    fn startup_jitter_zero_max_disables() {
        assert_eq!(
            startup_jitter("attack-worker-7", Duration::ZERO),
            Duration::ZERO
        );
    }

    #[test]
    fn startup_jitter_spreads_distinct_hostnames() {
        let max = Duration::from_millis(3_000);
        let slots: HashSet<Duration> = (0..50)
            .map(|i| startup_jitter(&format!("attack-worker-{i}"), max))
            .collect();
        assert!(
            slots.len() > 25,
            "expected a wide spread of slots, got {} distinct",
            slots.len()
        );
    }
}
