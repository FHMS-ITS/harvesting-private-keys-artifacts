use serde::{Deserialize, Serialize};
use std::{fs, io, path::Path};
use thiserror::Error;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Progress {
    pub version: u32,
    pub last_extracted_slot: u64,
    #[serde(default)]
    pub last_extracted_hash: String,
    #[serde(default)]
    pub resume_ladder: Vec<LadderAnchor>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LadderAnchor {
    pub slot: u64,
    pub hash: String,
}

pub const PROGRESS_VERSION: u32 = 1;

pub const LADDER_CAP: usize = 64;

impl Progress {
    pub fn fresh() -> Self {
        Self {
            version: PROGRESS_VERSION,
            last_extracted_slot: 0,
            last_extracted_hash: String::new(),
            resume_ladder: Vec::new(),
        }
    }

    pub fn resume_candidates(&self) -> Result<Vec<(u64, Vec<u8>)>, ProgressError> {
        let mut out = Vec::new();
        if let Some(primary) = self.resume_point()? {
            out.push(primary);
        }
        for anchor in &self.resume_ladder {
            let hash = hex::decode(&anchor.hash).map_err(|e| {
                ProgressError::Decode(format!(
                    "resume_ladder hash for slot {} is not valid hex: {e}",
                    anchor.slot
                ))
            })?;
            if out.first() == Some(&(anchor.slot, hash.clone())) {
                continue;
            }
            out.push((anchor.slot, hash));
        }
        Ok(out)
    }

    pub fn record_checkpoint(&mut self, slot: u64, hash_hex: String) {
        if self.last_extracted_slot != 0 && slot != self.last_extracted_slot {
            self.resume_ladder.insert(
                0,
                LadderAnchor {
                    slot: self.last_extracted_slot,
                    hash: std::mem::take(&mut self.last_extracted_hash),
                },
            );
            self.resume_ladder.truncate(LADDER_CAP);
        }
        self.last_extracted_slot = slot;
        self.last_extracted_hash = hash_hex;
    }

    pub fn resume_point(&self) -> Result<Option<(u64, Vec<u8>)>, ProgressError> {
        if self.last_extracted_slot == 0 {
            return Ok(None);
        }
        let hash = hex::decode(&self.last_extracted_hash).map_err(|e| {
            ProgressError::Decode(format!(
                "last_extracted_hash is not valid hex (slot {}): {e}",
                self.last_extracted_slot
            ))
        })?;
        if hash.is_empty() {
            return Err(ProgressError::Decode(format!(
                "last_extracted_slot {} has an empty last_extracted_hash — cannot form a resume point",
                self.last_extracted_slot
            )));
        }
        Ok(Some((self.last_extracted_slot, hash)))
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

/// `--resume` modes (docs/extractors/cardano.md "Resume contract").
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

const BLOCK_HASH_LEN: usize = 32;

pub fn parse_start_point(s: &str) -> Result<(u64, Vec<u8>), ProgressError> {
    let (slot_str, hash_str) = s.split_once(':').ok_or_else(|| {
        ProgressError::Decode(format!(
            "--start-point {s:?} is not \"<slot>:<hash_hex>\" (missing ':')"
        ))
    })?;
    let slot: u64 = slot_str.parse().map_err(|e| {
        ProgressError::Decode(format!("--start-point slot {slot_str:?} is not a u64: {e}"))
    })?;
    if slot == 0 {
        return Err(ProgressError::Decode(
            "--start-point slot is 0 (origin) — omit the flag to start from genesis".to_string(),
        ));
    }
    let hash = hex::decode(hash_str).map_err(|e| {
        ProgressError::Decode(format!(
            "--start-point hash {hash_str:?} is not valid hex: {e}"
        ))
    })?;
    if hash.len() != BLOCK_HASH_LEN {
        return Err(ProgressError::Decode(format!(
            "--start-point hash must be {BLOCK_HASH_LEN} bytes (Cardano blake2b-256 block hash), \
             got {}",
            hash.len()
        )));
    }
    Ok((slot, hash))
}

pub fn apply_start_point(
    progress: &mut Progress,
    start_point: Option<&str>,
) -> Result<(), ProgressError> {
    if let Some(s) = start_point {
        let (slot, hash) = parse_start_point(s)?;
        progress.last_extracted_slot = slot;
        progress.last_extracted_hash = hex::encode(&hash);
    }
    Ok(())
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
            "cardano-extractor-progress-{}-{}.json",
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
        p.last_extracted_hash = "abcd".to_string();
        save(&path, &p).expect("save");

        let loaded = load(&path).expect("load").expect("present");
        assert_eq!(loaded.last_extracted_slot, 12_345);
        assert_eq!(loaded.last_extracted_hash, "abcd");

        let _ = fs::remove_file(&path);
    }

    #[test]
    fn resume_point_is_none_at_origin() {
        assert_eq!(Progress::fresh().resume_point().unwrap(), None);
    }

    #[test]
    fn resume_point_carries_slot_and_decoded_hash() {
        let mut p = Progress::fresh();
        p.last_extracted_slot = 100;
        p.last_extracted_hash = "00ff".to_string();
        assert_eq!(p.resume_point().unwrap(), Some((100, vec![0x00, 0xff])));
    }

    #[test]
    fn record_checkpoint_advances_primary_and_pushes_ladder_newest_first() {
        let mut p = Progress::fresh();
        p.record_checkpoint(10, hex::encode([10u8; 32]));
        p.record_checkpoint(20, hex::encode([20u8; 32]));
        p.record_checkpoint(30, hex::encode([30u8; 32]));

        assert_eq!(p.last_extracted_slot, 30);
        assert_eq!(p.last_extracted_hash, hex::encode([30u8; 32]));
        let ladder_slots: Vec<u64> = p.resume_ladder.iter().map(|a| a.slot).collect();
        assert_eq!(ladder_slots, vec![20, 10]);

        let cands: Vec<u64> = p
            .resume_candidates()
            .unwrap()
            .iter()
            .map(|(s, _)| *s)
            .collect();
        assert_eq!(cands, vec![30, 20, 10]);
    }

    #[test]
    fn record_checkpoint_same_slot_only_refreshes_hash_no_ladder_growth() {
        let mut p = Progress::fresh();
        p.record_checkpoint(10, hex::encode([10u8; 32]));
        p.record_checkpoint(10, hex::encode([11u8; 32]));
        assert_eq!(p.last_extracted_slot, 10);
        assert_eq!(p.last_extracted_hash, hex::encode([11u8; 32]));
        assert!(
            p.resume_ladder.is_empty(),
            "same-slot flush must not grow the ladder"
        );
    }

    #[test]
    fn ladder_is_bounded_to_cap() {
        let mut p = Progress::fresh();
        for slot in 1..=(LADDER_CAP as u64 + 10) {
            p.record_checkpoint(slot, hex::encode([slot as u8; 32]));
        }
        assert_eq!(p.resume_ladder.len(), LADDER_CAP);
        assert_eq!(p.resume_ladder[0].slot, LADDER_CAP as u64 + 9);
    }

    #[test]
    fn resume_candidates_survive_a_serde_round_trip() {
        let legacy = r#"{"version":1,"last_extracted_slot":42,"last_extracted_hash":"00ff"}"#;
        let p: Progress = serde_json::from_str(legacy).expect("legacy loads");
        assert!(p.resume_ladder.is_empty());
        assert_eq!(p.resume_candidates().unwrap(), vec![(42, vec![0x00, 0xff])]);
    }

    #[test]
    fn resume_point_rejects_corrupt_anchor() {
        let mut p = Progress::fresh();
        p.last_extracted_slot = 100;
        p.last_extracted_hash = String::new();
        assert!(p.resume_point().is_err(), "empty hash at non-zero slot");

        p.last_extracted_hash = "not-hex".to_string();
        assert!(p.resume_point().is_err(), "malformed hash");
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

    #[test]
    fn parse_start_point_valid() {
        let hash_hex = "aa".repeat(32);
        let (slot, hash) = parse_start_point(&format!("13764000:{hash_hex}")).expect("valid");
        assert_eq!(slot, 13_764_000);
        assert_eq!(hash, vec![0xaa; 32]);
    }

    #[test]
    fn parse_start_point_rejects_malformed() {
        let h = "bb".repeat(32);
        assert!(parse_start_point(&h).is_err(), "missing ':'");
        assert!(
            parse_start_point(&format!("notaslot:{h}")).is_err(),
            "bad slot"
        );
        assert!(parse_start_point("100:nothex!!").is_err(), "bad hex");
        assert!(
            parse_start_point(&format!("100:{}", "cc".repeat(31))).is_err(),
            "31-byte hash"
        );
        assert!(
            parse_start_point(&format!("100:{}", "cc".repeat(33))).is_err(),
            "33-byte hash"
        );
        assert!(parse_start_point("100:").is_err(), "empty hash");
        assert!(
            parse_start_point(&format!("0:{h}")).is_err(),
            "slot 0 is origin — omit the flag"
        );
    }

    #[test]
    fn apply_start_point_overrides_resume_anchor() {
        let mut p = Progress::fresh();
        p.last_extracted_slot = 5;
        p.last_extracted_hash = hex::encode(vec![9u8; 32]);
        let hash_hex = "dd".repeat(32);
        apply_start_point(&mut p, Some(&format!("777:{hash_hex}"))).expect("apply");
        assert_eq!(p.last_extracted_slot, 777);
        assert_eq!(p.resume_point().unwrap(), Some((777, vec![0xdd; 32])));
    }

    #[test]
    fn apply_start_point_none_is_noop() {
        let mut p = Progress::fresh();
        p.last_extracted_slot = 42;
        p.last_extracted_hash = hex::encode(vec![7u8; 32]);
        apply_start_point(&mut p, None).expect("noop");
        assert_eq!(p.last_extracted_slot, 42);
        assert_eq!(p.last_extracted_hash, hex::encode(vec![7u8; 32]));
    }

    #[test]
    fn apply_start_point_propagates_parse_error() {
        let mut p = Progress::fresh();
        assert!(apply_start_point(&mut p, Some("garbage")).is_err());
        assert_eq!(p.last_extracted_slot, 0, "progress unchanged on error");
    }
}
