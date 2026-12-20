use anyhow::{Context, Result};
use bitcoin::BlockHash;
use serde::{Deserialize, Serialize};
use std::fs::File;
use std::io::Read;
use std::path::Path;

use extractor_common::reorg::RingBuffer;

type ReorgRing = RingBuffer<u32, BlockHash>;

pub const FORMAT_VERSION: u32 = 1;

pub const BITCOIN_DEFAULT_REORG_WINDOW: usize = 100;

fn default_reorg_buffer() -> ReorgRing {
    RingBuffer::new(BITCOIN_DEFAULT_REORG_WINDOW)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Progress {
    pub version: u32,
    pub last_checkpointed_height: u32,
    #[serde(default = "default_reorg_buffer")]
    pub reorg_buffer: ReorgRing,
}

impl Progress {
    pub fn resume_from(&self) -> u32 {
        self.last_checkpointed_height.saturating_add(1)
    }
}

pub fn load_optional(path: &Path) -> Result<Option<Progress>> {
    let mut f = match File::open(path) {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(anyhow::Error::from(e).context(format!("open {}", path.display()))),
    };
    let mut buf = String::new();
    f.read_to_string(&mut buf)
        .with_context(|| format!("read {}", path.display()))?;
    let p: Progress =
        serde_json::from_str(&buf).with_context(|| format!("decode {}", path.display()))?;
    if p.version != FORMAT_VERSION {
        anyhow::bail!(
            "progress file {} has unsupported version {} (expected {})",
            path.display(),
            p.version,
            FORMAT_VERSION,
        );
    }
    Ok(Some(p))
}

pub fn save(path: &Path, p: &Progress) -> Result<()> {
    if p.version != FORMAT_VERSION {
        anyhow::bail!(
            "refusing to write progress with unexpected version {} (expected {})",
            p.version,
            FORMAT_VERSION,
        );
    }
    extractor_common::atomic::write_json_atomic_fsync(path, p)
        .with_context(|| format!("write progress {}", path.display()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use bitcoin::BlockHash;
    use tempfile::tempdir;

    #[test]
    fn round_trip() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("progress.json");
        let p = Progress {
            version: FORMAT_VERSION,
            last_checkpointed_height: 100,
            reorg_buffer: RingBuffer::new(BITCOIN_DEFAULT_REORG_WINDOW),
        };
        save(&path, &p).unwrap();
        let got = load_optional(&path).unwrap().unwrap();
        assert_eq!(got.last_checkpointed_height, 100);
        assert_eq!(got.version, FORMAT_VERSION);
        assert_eq!(got.resume_from(), 101);
    }

    #[test]
    fn reorg_buffer_survives_save_load() {
        use bitcoin::hashes::Hash;
        let dir = tempdir().unwrap();
        let path = dir.path().join("progress.json");

        let mut buf = RingBuffer::new(8);
        buf.push(700_001, BlockHash::from_byte_array([0xa1; 32]))
            .unwrap();
        buf.push(700_002, BlockHash::from_byte_array([0xa2; 32]))
            .unwrap();
        buf.push(700_003, BlockHash::from_byte_array([0xa3; 32]))
            .unwrap();
        let p = Progress {
            version: FORMAT_VERSION,
            last_checkpointed_height: 700_003,
            reorg_buffer: buf,
        };
        save(&path, &p).unwrap();

        let got = load_optional(&path).unwrap().unwrap();
        assert_eq!(got.reorg_buffer.heights(), vec![700_001, 700_002, 700_003]);
        let snap = got.reorg_buffer.snapshot();
        assert_eq!(snap[2].hash, BlockHash::from_byte_array([0xa3; 32]));
    }

    #[test]
    fn legacy_file_without_reorg_buffer_loads_empty() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("progress.json");
        std::fs::write(&path, r#"{"version":1,"last_checkpointed_height":123}"#).unwrap();
        let got = load_optional(&path).unwrap().unwrap();
        assert_eq!(got.last_checkpointed_height, 123);
        assert!(
            got.reorg_buffer.is_empty(),
            "a legacy file must resume with an empty reorg buffer",
        );
    }

    #[test]
    fn missing_file_is_ok_none() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("nope.json");
        assert!(load_optional(&path).unwrap().is_none());
    }

    #[test]
    fn rejects_unsupported_version_on_load() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("progress.json");
        std::fs::write(&path, r#"{"version":99,"last_checkpointed_height":1}"#).unwrap();
        let err = load_optional(&path).unwrap_err().to_string();
        assert!(err.contains("unsupported version"), "got: {err}");
    }

    #[test]
    fn disk_format_is_checkpointed_only() {
        let p = Progress {
            version: FORMAT_VERSION,
            last_checkpointed_height: 42,
            reorg_buffer: RingBuffer::new(BITCOIN_DEFAULT_REORG_WINDOW),
        };
        let json = serde_json::to_string(&p).unwrap();
        assert!(json.contains("last_checkpointed_height"));
        assert!(json.contains("reorg_buffer"));
        assert!(
            !json.contains("last_completed_height"),
            "on-disk format leaks the deleted last_completed_height field: {json}"
        );

        let dir = tempdir().unwrap();
        let path = dir.path().join("progress.json");
        std::fs::write(
            &path,
            r#"{"version":1,"last_completed_height":10,"last_checkpointed_height":5}"#,
        )
        .unwrap();
        let err = load_optional(&path).unwrap_err();
        let full = format!("{err:#}");
        assert!(
            full.contains("last_completed_height") || full.contains("unknown field"),
            "legacy-shaped progress file must be rejected: got {full}"
        );
    }

    #[test]
    fn resume_from_is_checkpointed_plus_one() {
        let p = Progress {
            version: FORMAT_VERSION,
            last_checkpointed_height: 350_000,
            reorg_buffer: RingBuffer::new(BITCOIN_DEFAULT_REORG_WINDOW),
        };
        assert_eq!(p.resume_from(), 350_001);
    }
}
