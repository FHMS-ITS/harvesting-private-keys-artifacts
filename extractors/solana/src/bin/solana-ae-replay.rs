use std::cell::RefCell;
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{bail, Context, Result};
use clap::Parser;
use prometheus::Registry;
use serde::{Deserialize, Serialize};
use solana_extractor::{
    heartbeat, metrics, progress,
    sampling::PerKeyCounter,
    source::{OldFaithfulSource, RawBlock, SourceError},
    submit_sink::GrpcSubmitSink,
};

const SOURCE: &str = "solana";
const CHECKPOINT_EVERY: u64 = 100;
const SUBMIT_CONCURRENCY: usize = 4;
const SUBMIT_TIMEOUT: Duration = Duration::from_secs(30);

#[derive(Debug, Parser)]
#[command(
    name = "solana-ae-replay",
    about = "Replay a slots file through the Solana extractor"
)]
struct Cli {
    /// JSONL file, one `{"slot": N, "txs": ["<hex raw tx>", ...]}` per line, slots increasing.
    #[arg(long)]
    slots_file: PathBuf,
    /// `bn api` (or ae-capture) gRPC endpoint.
    #[arg(long)]
    bn_api_url: String,
    /// Fresh directory for progress.json (an existing progress.json is refused).
    #[arg(long)]
    state_dir: PathBuf,
    #[arg(long)]
    min_epoch: u64,
    #[arg(long)]
    max_epoch: u64,
    #[arg(long, value_parser = clap::value_parser!(u64).range(1..))]
    stride: u64,
    #[arg(long)]
    max_sigs_per_key: u64,
    /// Where to write the run summary JSON.
    #[arg(long)]
    summary_json: PathBuf,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct SlotLine {
    slot: u64,
    txs: Vec<String>,
}

struct FileSource {
    blocks: Vec<RawBlock>,
    requested: RefCell<Vec<(u64, Option<u64>)>>,
}

impl FileSource {
    fn parse(path: &Path, text: &str) -> Result<Self> {
        let mut blocks: Vec<RawBlock> = Vec::new();
        for (i, line) in text.lines().enumerate() {
            let lineno = i + 1;
            let where_ = || format!("{}:{lineno}", path.display());
            if line.trim().is_empty() {
                bail!("{}: empty line", where_());
            }
            let parsed: SlotLine = serde_json::from_str(line)
                .with_context(|| format!("{}: parse slot line", where_()))?;
            if let Some(prev) = blocks.last() {
                if parsed.slot <= prev.slot {
                    bail!(
                        "{}: slot {} not above previous slot {}",
                        where_(),
                        parsed.slot,
                        prev.slot
                    );
                }
            }
            let mut raw_txs = Vec::with_capacity(parsed.txs.len());
            for (j, tx) in parsed.txs.iter().enumerate() {
                raw_txs.push(
                    hex::decode(tx).with_context(|| format!("{}: tx {j} is not hex", where_()))?,
                );
            }
            blocks.push(RawBlock {
                slot: parsed.slot,
                raw_txs,
            });
        }
        if blocks.is_empty() {
            bail!("{}: no slots", path.display());
        }
        Ok(Self {
            blocks,
            requested: RefCell::new(Vec::new()),
        })
    }

    fn load(path: &Path) -> Result<Self> {
        let text = std::fs::read_to_string(path)
            .with_context(|| format!("read slots file {}", path.display()))?;
        Self::parse(path, &text)
    }
}

impl OldFaithfulSource for FileSource {
    fn stream_blocks(
        &self,
        start_slot: u64,
        end_slot: Option<u64>,
    ) -> Result<Box<dyn Iterator<Item = Result<RawBlock, SourceError>> + '_>, SourceError> {
        self.requested.borrow_mut().push((start_slot, end_slot));
        Ok(Box::new(
            self.blocks
                .iter()
                .filter(move |b| b.slot >= start_slot && end_slot.is_none_or(|end| b.slot <= end))
                .cloned()
                .map(Ok),
        ))
    }
}

#[derive(Debug, Serialize)]
struct Summary {
    precompile_invalid: u64,
    precompile_verify_failed: u64,
    last_extracted_slot: u64,
    stream_calls: Vec<(u64, Option<u64>)>,
}

fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .init();
    let cli = Cli::parse();
    if cli.min_epoch > cli.max_epoch {
        bail!(
            "--min-epoch ({}) must be <= --max-epoch ({})",
            cli.min_epoch,
            cli.max_epoch
        );
    }
    let source = FileSource::load(&cli.slots_file)?;

    let progress_path = cli.state_dir.join(SOURCE).join("progress.json");
    let mut progress = progress::resolve(progress::ResumeMode::None, &progress_path)
        .with_context(|| format!("resolve progress at {}", progress_path.display()))?;
    let registry = Registry::new();
    let metrics = metrics::Metrics::new(&registry).context("register metrics")?;
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .context("build tokio runtime")?;
    let sink = runtime
        .block_on(GrpcSubmitSink::connect(
            &cli.bn_api_url,
            SUBMIT_TIMEOUT,
            runtime.handle().clone(),
            "solana-ae-",
        ))
        .map_err(anyhow::Error::msg)
        .with_context(|| format!("connect to bn api at {}", cli.bn_api_url))?;
    let mut key_counter = PerKeyCounter::default();
    let progress_state = heartbeat::ProgressState::<heartbeat::Epoch>::new();

    solana_extractor::run(
        &source,
        &sink,
        &metrics,
        SOURCE,
        &mut progress,
        &progress_path,
        CHECKPOINT_EVERY,
        Some(cli.min_epoch),
        Some(cli.max_epoch),
        cli.stride,
        Some(cli.max_sigs_per_key),
        &mut key_counter,
        &progress_state,
        SUBMIT_CONCURRENCY,
        None,
        None,
        None,
    )
    .context("run")?;

    let summary = Summary {
        precompile_invalid: metrics.precompile_invalid_total.get(),
        precompile_verify_failed: metrics.precompile_verify_failed_total.get(),
        last_extracted_slot: progress.last_extracted_slot,
        stream_calls: source.requested.borrow().clone(),
    };
    let body = serde_json::to_vec_pretty(&summary).context("encode summary")?;
    std::fs::write(&cli.summary_json, body)
        .with_context(|| format!("write summary {}", cli.summary_json.display()))?;
    Ok(())
}
