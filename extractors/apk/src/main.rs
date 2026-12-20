use std::collections::BTreeSet;
use std::path::PathBuf;
use std::time::Duration;

use anyhow::{bail, Context, Result};
use apk_extractor::bundle::assemble_bundles;
use apk_extractor::extract::extract_apk;
use apk_extractor::sink::GrpcSubmitSink;
use clap::Parser;

#[derive(Parser, Debug)]
#[command(
    name = "apk-extractor",
    about = "Extract ECDSA signatures from APK signing blocks"
)]
struct Cli {
    /// Glob pattern of input .apk files (repeatable, e.g. --input 'apks/**/*.apk').
    #[arg(long, required = true)]
    input: Vec<String>,
    /// bn api gRPC endpoint (http://host:port).
    #[arg(long)]
    api_addr: String,
    /// Registered bn.sources name.
    #[arg(long, default_value = "apk")]
    source: String,
    /// Per-SubmitBatch call timeout, in seconds.
    #[arg(long, default_value_t = 30)]
    submit_timeout_secs: u64,
}

#[derive(Default)]
struct RunStats {
    files: usize,
    errored_files: usize,
    verified: usize,
    skipped_non_ecdsa: usize,
    dropped: usize,
    bundles: usize,
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .init();

    let cli = Cli::parse();
    let files = expand_globs(&cli.input)?;
    if files.is_empty() {
        bail!("no files matched {:?}", cli.input);
    }

    let mut sink =
        GrpcSubmitSink::connect(&cli.api_addr, Duration::from_secs(cli.submit_timeout_secs))
            .await
            .context("connect to bn api")?;

    let mut stats = RunStats::default();
    for path in files {
        stats.files += 1;
        let bytes = std::fs::read(&path).with_context(|| format!("read {}", path.display()))?;
        let (sigs, ex) = match extract_apk(&bytes) {
            Ok(v) => v,
            Err(e) => {
                stats.errored_files += 1;
                tracing::warn!("apk-extractor: {}: {e:#}", path.display());
                continue;
            }
        };
        stats.verified += ex.verified;
        stats.skipped_non_ecdsa += ex.skipped_non_ecdsa;
        stats.dropped += ex.dropped;

        for bundle in assemble_bundles(sigs, &cli.source, &path.display().to_string()) {
            sink.submit(bundle).await.context("submit bundle")?;
            stats.bundles += 1;
        }
    }

    tracing::info!(
        "apk-extractor: files={} errored={} bundles={} verified={} (non-ecdsa={} dropped={})",
        stats.files,
        stats.errored_files,
        stats.bundles,
        stats.verified,
        stats.skipped_non_ecdsa,
        stats.dropped,
    );
    Ok(())
}

fn expand_globs(patterns: &[String]) -> Result<Vec<PathBuf>> {
    let mut set = BTreeSet::new();
    for p in patterns {
        let entries = glob::glob(p).with_context(|| format!("bad glob {p:?}"))?;
        for entry in entries {
            let path = entry.with_context(|| format!("glob {p:?}"))?;
            set.insert(path);
        }
    }
    Ok(set.into_iter().collect())
}
