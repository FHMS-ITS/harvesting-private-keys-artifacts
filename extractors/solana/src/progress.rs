use serde::{Deserialize, Serialize};
use std::{fs, io, path::Path};
use thiserror::Error;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Progress {
    pub version: u32,
    pub last_extracted_slot: u64,
}

pub const PROGRESS_VERSION: u32 = 1;

impl Progress {
    pub fn fresh() -> Self {
        Self {
            version: PROGRESS_VERSION,
            last_extracted_slot: 0,
        }
    }
}

#[derive(Debug, Error)]
pub enum ProgressError {
    #[error("io {0}: {1}")]
    Io(String, io::Error),
    #[error("decode {0}")]
    Decode(String),
    #[error("unsupported progress.json version {0} (this binary writes v{1})")]
    UnsupportedVersion(u32, u32),
}

pub fn load(path: &Path) -> Result<Option<Progress>, ProgressError> {
    match fs::read(path) {
        Ok(bytes) => {
            let parsed: Progress =
                serde_json::from_slice(&bytes).map_err(|e| ProgressError::Decode(e.to_string()))?;
            if parsed.version != PROGRESS_VERSION {
                return Err(ProgressError::UnsupportedVersion(
                    parsed.version,
                    PROGRESS_VERSION,
                ));
            }
            Ok(Some(parsed))
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(ProgressError::Io(path.display().to_string(), e)),
    }
}

pub fn save(path: &Path, progress: &Progress) -> Result<(), ProgressError> {
    extractor_common::atomic::write_json_pretty(path, progress)
        .map_err(|e| ProgressError::Io(path.display().to_string(), e))
}

/// `--resume` modes (docs/extractors/solana.md "Resume contract").
#[derive(Debug, Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
pub enum ResumeMode {
    /// Default. Load `progress.json` if it exists; start fresh otherwise.
    Auto,
    /// Refuse to start if any `progress.json` exists — protects against an
    /// operator accidentally clobbering live state.
    None,
    /// Delete any `progress.json` and start fresh. Use after a deliberate
    /// rebuild.
    Rebuild,
}

pub fn resolve(mode: ResumeMode, path: &Path) -> Result<Progress, ProgressError> {
    match mode {
        ResumeMode::Auto => match load(path)? {
            Some(p) => Ok(p),
            None => Ok(Progress::fresh()),
        },
        ResumeMode::None => {
            if path.exists() {
                return Err(ProgressError::Io(
                    path.display().to_string(),
                    io::Error::new(
                        io::ErrorKind::AlreadyExists,
                        "--resume none with an existing progress.json (refuse to clobber)",
                    ),
                ));
            }
            Ok(Progress::fresh())
        }
        ResumeMode::Rebuild => {
            match fs::remove_file(path) {
                Ok(()) => {}
                Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                Err(e) => return Err(ProgressError::Io(path.display().to_string(), e)),
            }
            Ok(Progress::fresh())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmp_path() -> std::path::PathBuf {
        use std::sync::atomic::{AtomicU64, Ordering};
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let n = COUNTER.fetch_add(1, Ordering::SeqCst);
        let mut p = std::env::temp_dir();
        p.push(format!(
            "solana-extractor-progress-{}-{}.json",
            std::process::id(),
            n,
        ));
        p
    }

    #[test]
    fn save_and_load_round_trip() {
        let path = tmp_path();
        let _ = fs::remove_file(&path);

        let mut p = Progress::fresh();
        p.last_extracted_slot = 12_345;
        save(&path, &p).expect("save");

        let loaded = load(&path).expect("load").expect("present");
        assert_eq!(loaded.last_extracted_slot, 12_345);

        let _ = fs::remove_file(&path);
    }

    #[test]
    fn load_missing_file_is_ok_none() {
        let path = tmp_path();
        let _ = fs::remove_file(&path);
        assert!(load(&path).unwrap().is_none());
    }

    #[test]
    fn resume_none_refuses_existing_progress() {
        let path = tmp_path();
        save(&path, &Progress::fresh()).expect("seed");
        let err = resolve(ResumeMode::None, &path).expect_err("must refuse");
        match err {
            ProgressError::Io(_, e) => assert_eq!(e.kind(), io::ErrorKind::AlreadyExists),
            other => panic!("wrong error: {other:?}"),
        }
        fs::remove_file(&path).unwrap();
    }

    #[test]
    fn resume_rebuild_clears_existing() {
        let path = tmp_path();
        let mut p = Progress::fresh();
        p.last_extracted_slot = 99;
        save(&path, &p).expect("seed");
        let fresh = resolve(ResumeMode::Rebuild, &path).expect("rebuild");
        assert_eq!(fresh.last_extracted_slot, 0);
        assert!(!path.exists(), "rebuild removed the file");
    }
}
