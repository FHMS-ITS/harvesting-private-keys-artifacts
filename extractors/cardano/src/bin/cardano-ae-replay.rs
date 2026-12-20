use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{bail, Context, Result};
use clap::Parser;
use pallas::ledger::traverse::MultiEraBlock;
use prometheus::Registry;
use serde::Serialize;

use cardano_extractor::{
    block, metrics, progress,
    source::{BlockSource, BlockStream, RawBlock, SourceError},
};
use extractor_common::heartbeat::ProgressState;
use extractor_common::keycount::PerKeyCounter;
use extractor_common::submit_sink::GrpcSubmitSink;

const SOURCE: &str = "cardano";
const MAINNET_MAGIC: u64 = 764_824_073;
const CHECKPOINT_EVERY: u64 = 100;
const SUBMIT_CONCURRENCY: usize = 4;
const SUBMIT_TIMEOUT: Duration = Duration::from_secs(30);
const KINDS: [&str; 7] = [
    block::KIND_TX_VKEY,
    block::KIND_TX_BOOTSTRAP,
    block::KIND_BYRON_TX,
    block::KIND_OPCERT,
    block::KIND_KES_LEAF,
    block::KIND_BYRON_BLOCK,
    block::KIND_BYRON_DLGCERT,
];

#[derive(Debug, Parser)]
#[command(
    name = "cardano-ae-replay",
    about = "Replay a blocks file through the Cardano extractor"
)]
struct Cli {
    /// One hex-encoded era-tagged block CBOR per line, in chain order.
    #[arg(long)]
    blocks_file: PathBuf,
    /// `bn api` (or ae-capture) gRPC endpoint.
    #[arg(long)]
    bn_api_url: String,
    /// Fresh directory for progress.json (an existing progress.json is refused).
    #[arg(long)]
    state_dir: PathBuf,
    /// Where to write the run summary JSON.
    #[arg(long)]
    summary_json: PathBuf,
}

struct FileBlockSource {
    blocks: Vec<RawBlock>,
}

impl FileBlockSource {
    fn parse(path: &Path, text: &str) -> Result<Self> {
        let mut blocks = Vec::new();
        for (i, line) in text.lines().enumerate() {
            let where_ = || format!("{}:{}", path.display(), i + 1);
            if line.trim().is_empty() {
                bail!("{}: empty line", where_());
            }
            let bytes = hex::decode(line).with_context(|| format!("{}: not hex", where_()))?;
            let (slot, hash) = {
                let decoded = MultiEraBlock::decode(&bytes)
                    .with_context(|| format!("{}: decode block", where_()))?;
                (decoded.slot(), decoded.hash().as_ref().to_vec())
            };
            blocks.push(RawBlock { slot, hash, bytes });
        }
        if blocks.is_empty() {
            bail!("{}: no blocks", path.display());
        }
        Ok(Self { blocks })
    }

    fn load(path: &Path) -> Result<Self> {
        let text = std::fs::read_to_string(path)
            .with_context(|| format!("read blocks file {}", path.display()))?;
        Self::parse(path, &text)
    }
}

impl BlockSource for FileBlockSource {
    fn stream_blocks(&self, candidates: &[(u64, Vec<u8>)]) -> Result<BlockStream<'_>, SourceError> {
        let tip_slot = self.blocks.last().map(|b| b.slot);
        if candidates.is_empty() {
            return Ok(BlockStream {
                tip_slot,
                resume_point: None,
                blocks: Box::new(self.blocks.iter().cloned().map(Ok)),
            });
        }
        for (slot, hash) in candidates {
            if let Some(i) = self
                .blocks
                .iter()
                .position(|b| b.slot == *slot && &b.hash == hash)
            {
                return Ok(BlockStream {
                    tip_slot,
                    resume_point: Some((*slot, hash.clone())),
                    blocks: Box::new(self.blocks[i + 1..].iter().cloned().map(Ok)),
                });
            }
        }
        Err(SourceError::NoIntersection {
            slot: candidates[0].0,
        })
    }
}

#[derive(Debug, Serialize)]
struct Summary {
    blocks_decoded: u64,
    sigs_extracted: BTreeMap<&'static str, u64>,
    last_extracted_slot: u64,
}

fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .init();
    let cli = Cli::parse();
    let source = FileBlockSource::load(&cli.blocks_file)?;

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
            "cardano-ae-",
        ))
        .map_err(anyhow::Error::msg)
        .with_context(|| format!("connect to bn api at {}", cli.bn_api_url))?;
    let mut key_counter = PerKeyCounter::default();
    let progress_state = ProgressState::new();

    let extract = |rb: &RawBlock| {
        block::extract_block(
            SOURCE,
            rb.slot,
            &rb.hash,
            &rb.bytes,
            MAINNET_MAGIC,
            &metrics,
            None,
            &mut key_counter,
        )
    };
    cardano_extractor::run(
        &source,
        extract,
        &sink,
        &mut progress,
        &progress_path,
        CHECKPOINT_EVERY,
        &progress_state,
        SUBMIT_CONCURRENCY,
        &metrics,
        None,
        None,
    )
    .context("run")?;

    let summary = Summary {
        blocks_decoded: metrics.blocks_decoded_total.get(),
        sigs_extracted: KINDS
            .iter()
            .map(|k| {
                (
                    *k,
                    metrics.sigs_extracted_total.with_label_values(&[k]).get(),
                )
            })
            .collect(),
        last_extracted_slot: progress.last_extracted_slot,
    };
    let body = serde_json::to_vec_pretty(&summary).context("encode summary")?;
    std::fs::write(&cli.summary_json, body)
        .with_context(|| format!("write summary {}", cli.summary_json.display()))?;
    Ok(())
}
