use std::fs::{File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};

use super::cells::MeasureCell;
use super::error::MeasureError;

pub fn cells_sha256(cells: &[MeasureCell]) -> String {
    let mut h = Sha256::new();
    for c in cells {
        h.update(c.canonical().as_bytes());
        h.update(b"\n");
    }
    hex::encode(h.finalize())
}

pub fn shard_path(ckpt_dir: &Path, shard: u32) -> PathBuf {
    ckpt_dir.join(format!("shard-{shard:05}.jsonl"))
}

pub fn overhead_path(ckpt_dir: &Path) -> PathBuf {
    ckpt_dir.join("overhead.jsonl")
}

pub fn open_appender(path: &Path, truncate_to: Option<u64>) -> Result<File, MeasureError> {
    if let Some(n) = truncate_to {
        let f = OpenOptions::new()
            .write(true)
            .open(path)
            .map_err(|e| MeasureError::Io(format!("open {path:?} for truncate: {e}")))?;
        f.set_len(n)
            .map_err(|e| MeasureError::Io(format!("truncate {path:?} to {n}: {e}")))?;
    }
    OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
        .map_err(|e| MeasureError::Io(format!("open {path:?} for append: {e}")))
}

pub fn append_record<T: Serialize>(file: &mut File, rec: &T) -> Result<(), MeasureError> {
    let line = serde_json::to_string(rec)
        .map_err(|e| MeasureError::Io(format!("serialize record: {e}")))?;
    file.write_all(line.as_bytes())
        .and_then(|_| file.write_all(b"\n"))
        .and_then(|_| file.flush())
        .map_err(|e| MeasureError::Io(format!("append record: {e}")))
}

pub const CKPT_SCHEMA: &str = "bn.backfill.timing.ckpt/v1";

#[derive(Serialize, Deserialize, PartialEq, Debug, Clone)]
pub struct Manifest {
    pub schema: String,
    pub curve: String,
    pub algo: String,
    pub reduction: String,
    pub reduction_params: Value,
    pub reps: u32,
    pub seed: u64,
    pub config_sha256: String,
    pub cells_sha256: String,
    pub n_shards: u32,
}

pub fn manifest_path(ckpt_dir: &Path) -> PathBuf {
    ckpt_dir.join("manifest.json")
}

impl Manifest {
    pub fn manifest_exists(ckpt_dir: &Path) -> bool {
        manifest_path(ckpt_dir).exists()
    }

    pub fn write(&self, ckpt_dir: &Path) -> Result<(), MeasureError> {
        let json = serde_json::to_string_pretty(self)
            .map_err(|e| MeasureError::Io(format!("serialize manifest: {e}")))?;
        let path = manifest_path(ckpt_dir);
        std::fs::write(&path, json)
            .map_err(|e| MeasureError::Io(format!("write manifest {path:?}: {e}")))
    }

    pub fn load(ckpt_dir: &Path) -> Result<Manifest, MeasureError> {
        let path = manifest_path(ckpt_dir);
        let bytes = std::fs::read(&path)
            .map_err(|e| MeasureError::Io(format!("read manifest {path:?}: {e}")))?;
        serde_json::from_slice(&bytes)
            .map_err(|e| MeasureError::Io(format!("parse manifest {path:?}: {e}")))
    }

    pub fn ensure_matches(&self, current: &Manifest) -> Result<(), MeasureError> {
        let mismatch = |field: &str, a: &dyn std::fmt::Display, b: &dyn std::fmt::Display| {
            Err(MeasureError::ManifestMismatch(format!(
                "{field}: committed {a} != current {b}"
            )))
        };
        if self.schema != current.schema {
            return mismatch("schema", &self.schema, &current.schema);
        }
        if self.curve != current.curve {
            return mismatch("curve", &self.curve, &current.curve);
        }
        if self.algo != current.algo {
            return mismatch("algo", &self.algo, &current.algo);
        }
        if self.reduction != current.reduction {
            return mismatch("reduction", &self.reduction, &current.reduction);
        }
        if self.reduction_params != current.reduction_params {
            return mismatch(
                "reduction_params",
                &self.reduction_params,
                &current.reduction_params,
            );
        }
        if self.reps != current.reps {
            return mismatch("reps", &self.reps, &current.reps);
        }
        if self.seed != current.seed {
            return mismatch("seed", &self.seed, &current.seed);
        }
        if self.config_sha256 != current.config_sha256 {
            return mismatch("config_sha256", &self.config_sha256, &current.config_sha256);
        }
        if self.cells_sha256 != current.cells_sha256 {
            return mismatch("cells_sha256", &self.cells_sha256, &current.cells_sha256);
        }
        if self.n_shards != current.n_shards {
            return mismatch("n_shards", &self.n_shards, &current.n_shards);
        }
        Ok(())
    }
}

pub fn scan_jsonl<T: DeserializeOwned>(path: &Path) -> Result<(Vec<T>, Option<u64>), MeasureError> {
    let bytes = match std::fs::read(path) {
        Ok(b) => b,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok((Vec::new(), None)),
        Err(e) => return Err(MeasureError::Io(format!("read checkpoint {path:?}: {e}"))),
    };
    let mut records = Vec::new();
    let mut line_start = 0usize;
    let mut good_end = 0u64;
    for i in 0..bytes.len() {
        if bytes[i] != b'\n' {
            continue;
        }
        let line = &bytes[line_start..i];
        match serde_json::from_slice::<T>(line) {
            Ok(rec) => {
                records.push(rec);
                good_end = (i + 1) as u64;
                line_start = i + 1;
            }
            Err(_) => return Ok((records, Some(good_end))),
        }
    }
    let truncate = if line_start < bytes.len() {
        Some(good_end)
    } else {
        None
    };
    Ok((records, truncate))
}

#[cfg(test)]
mod tests {
    use super::*;
    use hnp::{BiasPosition, BiasType};
    use serde_json::{json, Value};

    fn mc(bias_size: u32, signature_count: u32) -> MeasureCell {
        MeasureCell {
            bias_type: BiasType::Zero,
            bias_position: BiasPosition::Prefix,
            bias_size,
            signature_count,
            normalized: false,
            eliminate_alpha: true,
            centering: false,
            reconcile_orientation: false,
        }
    }

    #[test]
    fn cells_sha256_is_order_sensitive() {
        let forward = vec![mc(10, 2), mc(11, 3), mc(12, 4)];
        let mut reversed = forward.clone();
        reversed.reverse();
        assert_eq!(
            cells_sha256(&forward),
            cells_sha256(&forward.clone()),
            "deterministic for identical input"
        );
        assert_ne!(
            cells_sha256(&forward),
            cells_sha256(&reversed),
            "reordering the cells must change the hash"
        );
    }

    #[test]
    fn append_then_scan_round_trips_and_truncate_recovers_a_torn_line() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("shard-00000.jsonl");

        let mut f = open_appender(&p, None).unwrap();
        append_record(&mut f, &json!({"k": 1})).unwrap();
        append_record(&mut f, &json!({"k": 2})).unwrap();
        drop(f);
        let (recs, trunc) = scan_jsonl::<Value>(&p).unwrap();
        assert_eq!(recs.len(), 2);
        assert_eq!(trunc, None);

        {
            use std::io::Write as _;
            let mut raw = OpenOptions::new().append(true).open(&p).unwrap();
            raw.write_all(b"{\"k\": 3").unwrap();
        }
        let (_recs, trunc) = scan_jsonl::<Value>(&p).unwrap();
        assert!(trunc.is_some(), "torn line detected");

        let mut f = open_appender(&p, trunc).unwrap();
        append_record(&mut f, &json!({"k": 3})).unwrap();
        drop(f);
        let (recs, trunc) = scan_jsonl::<Value>(&p).unwrap();
        assert_eq!(recs.len(), 3, "all three records, no corruption");
        assert_eq!(trunc, None);
    }

    fn sample_manifest() -> Manifest {
        Manifest {
            schema: CKPT_SCHEMA.to_string(),
            curve: "SECP256K1".to_string(),
            algo: "ECDSA".to_string(),
            reduction: "bkz".to_string(),
            reduction_params: json!({ "block_size": 20 }),
            reps: 5,
            seed: 0,
            config_sha256: "abc123".to_string(),
            cells_sha256: "def456".to_string(),
            n_shards: 1024,
        }
    }

    #[test]
    fn manifest_roundtrips_through_disk() {
        let dir = tempfile::tempdir().unwrap();
        let m = sample_manifest();
        m.write(dir.path()).unwrap();
        assert_eq!(Manifest::load(dir.path()).unwrap(), m);
    }

    #[test]
    fn manifest_load_missing_fails_loud() {
        let dir = tempfile::tempdir().unwrap();
        assert!(Manifest::load(dir.path()).is_err());
    }

    #[test]
    fn manifest_matching_invocation_passes() {
        let m = sample_manifest();
        m.ensure_matches(&m.clone()).unwrap();
    }

    #[test]
    fn manifest_mismatch_fails_loud_naming_the_field() {
        let committed = sample_manifest();
        let mut current = committed.clone();
        current.reps = committed.reps + 1;
        let msg = committed.ensure_matches(&current).unwrap_err().to_string();
        assert!(
            msg.contains("reps"),
            "error must name the differing field: {msg}"
        );
    }

    #[test]
    fn manifest_mismatch_on_cells_sha_fails_even_when_config_matches() {
        let committed = sample_manifest();
        let mut current = committed.clone();
        current.cells_sha256 = "changed".to_string();
        let msg = committed.ensure_matches(&current).unwrap_err().to_string();
        assert!(
            msg.contains("cells_sha256"),
            "must name cells_sha256: {msg}"
        );
    }

    #[test]
    fn scan_jsonl_returns_complete_lines_and_no_truncate_when_well_formed() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("s.jsonl");
        std::fs::write(&p, "{\"k\":1}\n{\"k\":2}\n").unwrap();
        let (recs, trunc) = scan_jsonl::<Value>(&p).unwrap();
        assert_eq!(recs.len(), 2);
        assert_eq!(trunc, None);
    }

    #[test]
    fn scan_jsonl_excludes_and_truncates_a_torn_trailing_line() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("s.jsonl");
        let good = "{\"k\":1}\n{\"k\":2}\n";
        std::fs::write(&p, format!("{good}{{\"k\":3")).unwrap();
        let (recs, trunc) = scan_jsonl::<Value>(&p).unwrap();
        assert_eq!(recs.len(), 2, "the torn trailing line is excluded");
        assert_eq!(
            trunc,
            Some(good.len() as u64),
            "truncate back to the end of the 2nd (last complete) line"
        );
    }

    #[test]
    fn scan_jsonl_missing_file_is_an_empty_checkpoint() {
        let dir = tempfile::tempdir().unwrap();
        let (recs, trunc) = scan_jsonl::<Value>(&dir.path().join("nope.jsonl")).unwrap();
        assert!(recs.is_empty());
        assert_eq!(trunc, None);
    }
}
