use std::time::Duration;

use anyhow::{Context, Result};
use clap::Parser;
use git_extractor::bundle::assemble_bundles;
use git_extractor::db;
use git_extractor::extract::{extract_commit, ExtractStats, ExtractedSig};
use git_extractor::keyserver::HkpKeyserver;
use git_extractor::recover::{recover_groups, RecoverStats};
use git_extractor::sink::GrpcSubmitSink;

#[derive(Parser, Debug)]
#[command(
    name = "git-extractor",
    about = "Extract + recover ECDSA signatures from signed Git commits"
)]
struct Cli {
    /// PostgreSQL DSN of the collector's gh_* tables.
    #[arg(long, env = "DATABASE_URL")]
    database_url: String,
    /// bn api gRPC endpoint (http://host:port).
    #[arg(long)]
    api_addr: String,
    /// Registered bn.sources name.
    #[arg(long, default_value = "git")]
    source: String,
    /// Resume cursor: only process commits with gh_sig_commits.id greater than
    /// this (0 processes the whole table).
    #[arg(long, default_value_t = 0)]
    after_id: i64,
    /// Rows fetched per page from PostgreSQL.
    #[arg(long, default_value_t = 1000)]
    batch_size: i64,
    /// Disable the PGP keyserver lookup (forces SEC1 recovery for PGP keys).
    #[arg(long)]
    no_keyserver: bool,
    /// Per-SubmitBatch call timeout, in seconds.
    #[arg(long, default_value_t = 30)]
    submit_timeout_secs: u64,
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .init();
    let cli = Cli::parse();

    let client = db::connect(&cli.database_url).await?;

    let mut extract_stats = ExtractStats::default();
    let mut sigs: Vec<ExtractedSig> = Vec::new();
    let mut cursor = cli.after_id;
    let mut max_id = cli.after_id;
    loop {
        let rows = db::fetch_signed_commits(&client, cursor, cli.batch_size)
            .await
            .context("fetch signed commits")?;
        if rows.is_empty() {
            break;
        }
        for row in rows {
            cursor = row.id;
            max_id = max_id.max(row.id);
            if let Some(sig) = extract_commit(
                &row.repo_full_name,
                &row.commit_sha,
                &row.commit_raw,
                &mut extract_stats,
            ) {
                sigs.push(sig);
            }
        }
    }

    tracing::info!(
        "git-extractor: extracted commits={} pgp={} ssh={} x509={} (skipped_non_ecdsa={} unknown={} parse_failed={} tag_mismatch={})",
        extract_stats.commits,
        extract_stats.pgp_ecdsa,
        extract_stats.ssh_ecdsa,
        extract_stats.x509_ecdsa,
        extract_stats.skipped_non_ecdsa,
        extract_stats.unknown_scheme,
        extract_stats.parse_failed,
        extract_stats.tag_mismatch,
    );

    let keyserver = HkpKeyserver::default();
    let mut recover_stats = RecoverStats::default();
    let groups = recover_groups(sigs, &keyserver, !cli.no_keyserver, &mut recover_stats);

    tracing::info!(
        "git-extractor: recovered groups={} (embedded={} keyserver={} recovered={} unresolved_dropped={} bad_key_dropped={}) sigs_emitted={} sigs_dropped={}",
        recover_stats.groups,
        recover_stats.resolved_embedded,
        recover_stats.resolved_keyserver,
        recover_stats.resolved_recovered,
        recover_stats.dropped_unresolved,
        recover_stats.dropped_bad_key,
        recover_stats.sigs_emitted,
        recover_stats.sigs_dropped,
    );

    let bundles = assemble_bundles(groups, &cli.source);
    let mut sink =
        GrpcSubmitSink::connect(&cli.api_addr, Duration::from_secs(cli.submit_timeout_secs))
            .await
            .context("connect to bn api")?;
    let mut submitted = 0usize;
    for bundle in bundles {
        sink.submit(bundle).await.context("submit bundle")?;
        submitted += 1;
    }

    tracing::info!(
        "git-extractor: submitted {submitted} bundle(s); last processed gh_sig_commits.id={max_id}"
    );
    Ok(())
}
