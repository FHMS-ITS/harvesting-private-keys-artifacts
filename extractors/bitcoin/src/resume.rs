use anyhow::{Context, Result};
use clap::ValueEnum;
use std::path::Path;

use crate::progress::{self};

/// CLI flag: how to interact with pre-existing local resume state.
#[derive(Copy, Clone, Debug, Eq, PartialEq, ValueEnum)]
pub enum ResumeMode {
    /// Resume from the local progress file + UTXO checkpoint if both are present.
    Auto,
    /// Refuse to start if a progress file OR UTXO checkpoint already
    /// exists. Operators use this when they want certainty that the run
    /// starts from a clean slate.
    None,
    /// Delete the progress file, UTXO checkpoint, and orphan JSONL and
    /// start fresh.
    Rebuild,
}

#[derive(Debug, Eq, PartialEq)]
pub enum ResumeDecision {
    Fresh,
    ResumeAt { start: u32, last_checkpointed: u32 },
}

pub fn resolve_resume(
    mode: ResumeMode,
    progress_path: &Path,
    checkpoint_path: &Path,
    orphans_path: &Path,
) -> Result<ResumeDecision> {
    match mode {
        ResumeMode::Rebuild => {
            for p in [progress_path, checkpoint_path, orphans_path] {
                if p.exists() {
                    std::fs::remove_file(p)
                        .with_context(|| format!("rebuild: rm {}", p.display()))?;
                }
            }
            Ok(ResumeDecision::Fresh)
        }
        ResumeMode::None => {
            if progress_path.exists() {
                anyhow::bail!(
                    "--resume none: refusing to start; progress file already exists at {}. \
                     Pass --resume rebuild to discard, or --resume auto to continue from it.",
                    progress_path.display(),
                );
            }
            if checkpoint_path.exists() {
                anyhow::bail!(
                    "--resume none: refusing to start; UTXO checkpoint already exists at {}. \
                     Pass --resume rebuild to discard.",
                    checkpoint_path.display(),
                );
            }
            Ok(ResumeDecision::Fresh)
        }
        ResumeMode::Auto => match progress::load_optional(progress_path)? {
            None => Ok(ResumeDecision::Fresh),
            Some(p) => {
                if !checkpoint_path.exists() {
                    anyhow::bail!(
                            "--resume auto: progress file present (last_checkpointed_height={}) \
                             but UTXO checkpoint missing at {}. Pass --resume rebuild to start over.",
                            p.last_checkpointed_height, checkpoint_path.display(),
                        );
                }
                Ok(ResumeDecision::ResumeAt {
                    start: p.resume_from(),
                    last_checkpointed: p.last_checkpointed_height,
                })
            }
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    fn paths(
        dir: &tempfile::TempDir,
    ) -> (std::path::PathBuf, std::path::PathBuf, std::path::PathBuf) {
        (
            dir.path().join("progress.json"),
            dir.path().join("utxo.bin"),
            dir.path().join("orphans.jsonl"),
        )
    }

    #[test]
    fn none_rejects_existing_progress_file() {
        let dir = tempdir().unwrap();
        let (pp, cp, op) = paths(&dir);
        std::fs::write(&pp, r#"{"version":1,"last_checkpointed_height":5}"#).unwrap();
        let err = resolve_resume(ResumeMode::None, &pp, &cp, &op).unwrap_err();
        let full = format!("{err:#}");
        assert!(
            full.contains("progress"),
            "err must mention progress: {full}"
        );
    }

    #[test]
    fn none_rejects_existing_utxo_checkpoint() {
        let dir = tempdir().unwrap();
        let (pp, cp, op) = paths(&dir);
        std::fs::write(&cp, b"\xde\xad\xbe\xef").unwrap();
        let err = resolve_resume(ResumeMode::None, &pp, &cp, &op).unwrap_err();
        let full = format!("{err:#}");
        assert!(
            full.contains("UTXO") || full.contains("utxo"),
            "err must mention UTXO: {full}"
        );
    }

    #[test]
    fn none_allows_existing_orphan_jsonl() {
        let dir = tempdir().unwrap();
        let (pp, cp, op) = paths(&dir);
        std::fs::write(&op, "old orphan line\n").unwrap();
        let decision = resolve_resume(ResumeMode::None, &pp, &cp, &op).unwrap();
        assert_eq!(decision, ResumeDecision::Fresh);
        assert!(op.exists());
    }

    #[test]
    fn none_is_fresh_on_empty_dir() {
        let dir = tempdir().unwrap();
        let (pp, cp, op) = paths(&dir);
        let decision = resolve_resume(ResumeMode::None, &pp, &cp, &op).unwrap();
        assert_eq!(decision, ResumeDecision::Fresh);
    }

    #[test]
    fn auto_resumes_at_checkpointed_plus_one() {
        let dir = tempdir().unwrap();
        let (pp, cp, op) = paths(&dir);
        std::fs::write(&pp, r#"{"version":1,"last_checkpointed_height":100}"#).unwrap();
        std::fs::write(&cp, b"\xde\xad").unwrap();
        let decision = resolve_resume(ResumeMode::Auto, &pp, &cp, &op).unwrap();
        assert_eq!(
            decision,
            ResumeDecision::ResumeAt {
                start: 101,
                last_checkpointed: 100
            }
        );
    }

    #[test]
    fn auto_requires_utxo_if_progress_exists() {
        let dir = tempdir().unwrap();
        let (pp, cp, op) = paths(&dir);
        std::fs::write(&pp, r#"{"version":1,"last_checkpointed_height":100}"#).unwrap();
        let err = resolve_resume(ResumeMode::Auto, &pp, &cp, &op).unwrap_err();
        let full = format!("{err:#}");
        assert!(
            full.contains("UTXO") || full.contains("utxo") || full.contains("checkpoint"),
            "err must mention the missing UTXO checkpoint: {full}",
        );
    }

    #[test]
    fn auto_fresh_if_no_progress() {
        let dir = tempdir().unwrap();
        let (pp, cp, op) = paths(&dir);
        let decision = resolve_resume(ResumeMode::Auto, &pp, &cp, &op).unwrap();
        assert_eq!(decision, ResumeDecision::Fresh);
    }

    #[test]
    fn rebuild_deletes_state_and_returns_fresh() {
        let dir = tempdir().unwrap();
        let (pp, cp, op) = paths(&dir);
        std::fs::write(&pp, r#"{"version":1,"last_checkpointed_height":50}"#).unwrap();
        std::fs::write(&cp, b"\x00\x01\x02").unwrap();
        std::fs::write(&op, "old orphan\n").unwrap();

        let decision = resolve_resume(ResumeMode::Rebuild, &pp, &cp, &op).unwrap();
        assert_eq!(decision, ResumeDecision::Fresh);
        assert!(!pp.exists(), "rebuild must delete progress.json");
        assert!(!cp.exists(), "rebuild must delete utxo.bin");
        assert!(!op.exists(), "rebuild must delete orphans.jsonl");
    }

    #[test]
    fn rebuild_tolerates_missing_files() {
        let dir = tempdir().unwrap();
        let (pp, cp, op) = paths(&dir);
        let decision = resolve_resume(ResumeMode::Rebuild, &pp, &cp, &op).unwrap();
        assert_eq!(decision, ResumeDecision::Fresh);
    }
}
