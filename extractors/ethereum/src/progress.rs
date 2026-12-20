use alloy_primitives::B256;
use extractor_common::reorg::RingBuffer;
use serde::{Deserialize, Serialize};
use std::{fs, io, path::Path};
use thiserror::Error;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Progress {
    pub version: u32,
    pub last_extracted_height: u64,
    pub reorg_buffer: RingBuffer<u64, B256>,
}

pub const PROGRESS_VERSION: u32 = 1;

impl Progress {
    pub fn fresh(reorg_window: usize) -> Self {
        Self {
            version: PROGRESS_VERSION,
            last_extracted_height: 0,
            reorg_buffer: RingBuffer::new(reorg_window),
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

/// `--resume` modes (docs/extractors/ethereum.md § Resume contract).
#[derive(Debug, Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
pub enum ResumeMode {
    /// Default. Load `progress.json` if it exists; start fresh otherwise.
    Auto,
    /// Refuse to start if any `progress.json` exists — protects against an
    /// operator accidentally clobbering live state.
    None,
    /// Delete any `progress.json` and start fresh from `--start-block` (or
    /// 0). Use after a deliberate rebuild.
    Rebuild,
}

pub fn resolve(
    mode: ResumeMode,
    path: &Path,
    reorg_window: usize,
) -> Result<Progress, ProgressError> {
    match mode {
        ResumeMode::Auto => match load(path)? {
            Some(p) => Ok(p),
            None => Ok(Progress::fresh(reorg_window)),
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
            Ok(Progress::fresh(reorg_window))
        }
        ResumeMode::Rebuild => {
            match fs::remove_file(path) {
                Ok(()) => {}
                Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                Err(e) => return Err(ProgressError::Io(path.display().to_string(), e)),
            }
            Ok(Progress::fresh(reorg_window))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloy_primitives::B256;

    fn tmp_path() -> std::path::PathBuf {
        use std::sync::atomic::{AtomicU64, Ordering};
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let n = COUNTER.fetch_add(1, Ordering::SeqCst);
        let mut p = std::env::temp_dir();
        p.push(format!(
            "ethereum-extractor-progress-{}-{}.json",
            std::process::id(),
            n,
        ));
        p
    }

    #[test]
    fn save_and_load_round_trip() {
        let path = tmp_path();
        let _ = fs::remove_file(&path);

        let mut p = Progress::fresh(8);
        p.last_extracted_height = 12_345;
        p.reorg_buffer
            .push(12_341, B256::repeat_byte(0xa1))
            .unwrap();
        p.reorg_buffer
            .push(12_342, B256::repeat_byte(0xa2))
            .unwrap();
        save(&path, &p).expect("save");

        let loaded = load(&path).expect("load").expect("present");
        assert_eq!(loaded.last_extracted_height, 12_345);
        assert_eq!(loaded.reorg_buffer.heights(), vec![12_341, 12_342]);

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
        save(&path, &Progress::fresh(4)).expect("seed");
        let err = resolve(ResumeMode::None, &path, 4).expect_err("must refuse");
        match err {
            ProgressError::Io(_, e) => assert_eq!(e.kind(), io::ErrorKind::AlreadyExists),
            other => panic!("wrong error: {other:?}"),
        }
        fs::remove_file(&path).unwrap();
    }

    #[test]
    fn resume_rebuild_clears_existing() {
        let path = tmp_path();
        let mut p = Progress::fresh(2);
        p.last_extracted_height = 99;
        save(&path, &p).expect("seed");
        let fresh = resolve(ResumeMode::Rebuild, &path, 2).expect("rebuild");
        assert_eq!(fresh.last_extracted_height, 0);
        assert!(fresh.reorg_buffer.is_empty());
        assert!(!path.exists(), "rebuild removed the file");
    }
}
