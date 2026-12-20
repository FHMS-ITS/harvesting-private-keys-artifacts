use anyhow::{Context, Result};
use tokio_postgres::{Client, NoTls};

#[derive(Debug, Clone)]
pub struct CommitRow {
    pub id: i64,
    pub repo_full_name: String,
    pub commit_sha: String,
    pub commit_raw: Vec<u8>,
}

pub async fn connect(dsn: &str) -> Result<Client> {
    let (client, conn) = tokio_postgres::connect(dsn, NoTls)
        .await
        .context("connect to PostgreSQL")?;
    tokio::spawn(async move {
        if let Err(e) = conn.await {
            tracing::error!("git-extractor: postgres connection error: {e}");
        }
    });
    Ok(client)
}

pub async fn fetch_signed_commits(
    client: &Client,
    after_id: i64,
    limit: i64,
) -> Result<Vec<CommitRow>> {
    let rows = client
        .query(
            "SELECT c.id, r.full_name, c.commit_sha, c.commit_raw \
             FROM gh_sig_commits c \
             JOIN gh_repos r ON c.repo_id = r.id \
             WHERE c.id > $1 \
             ORDER BY c.id ASC \
             LIMIT $2",
            &[&after_id, &limit],
        )
        .await
        .context("query gh_sig_commits")?;
    rows.into_iter()
        .map(|row| {
            Ok(CommitRow {
                id: row.try_get(0).context("read id")?,
                repo_full_name: row.try_get(1).context("read full_name")?,
                commit_sha: row.try_get(2).context("read commit_sha")?,
                commit_raw: row.try_get(3).context("read commit_raw")?,
            })
        })
        .collect()
}
