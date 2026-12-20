use serde::Serialize;
use std::path::Path;

pub fn write_json_atomic_fsync<T: Serialize>(path: &Path, value: &T) -> std::io::Result<()> {
    use std::fs::{File, OpenOptions};
    use std::io::Write;

    let tmp = {
        let stem = path.file_name().ok_or_else(|| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!("checkpoint path has no file name: {}", path.display()),
            )
        })?;
        let mut t = path.to_path_buf();
        t.set_file_name(format!("{}.tmp", stem.to_string_lossy()));
        t
    };
    let body = serde_json::to_string_pretty(value).map_err(std::io::Error::other)?;
    {
        let mut f = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .open(&tmp)?;
        f.write_all(body.as_bytes())?;
        f.sync_all()?;
    }
    std::fs::rename(&tmp, path)?;
    if let Some(parent) = path.parent() {
        match File::open(parent) {
            Ok(dir) => match dir.sync_all() {
                Ok(()) => {}
                Err(e) if e.kind() == std::io::ErrorKind::Unsupported => {}
                Err(e) => return Err(e),
            },
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

pub fn write_json_pretty<T: Serialize>(path: &Path, value: &T) -> std::io::Result<()> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let tmp = path.with_extension("json.tmp");
    let bytes = serde_json::to_vec_pretty(value).map_err(std::io::Error::other)?;
    std::fs::write(&tmp, &bytes)?;
    std::fs::rename(&tmp, path)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde::Deserialize;

    #[derive(Debug, Serialize, Deserialize, PartialEq, Eq)]
    struct Sample {
        version: u32,
        cursor: u64,
    }

    fn tmp_path(tag: &str) -> std::path::PathBuf {
        use std::sync::atomic::{AtomicU64, Ordering};
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let n = COUNTER.fetch_add(1, Ordering::SeqCst);
        let mut p = std::env::temp_dir();
        p.push(format!(
            "extractor-common-atomic-{}-{}-{}.json",
            tag,
            std::process::id(),
            n,
        ));
        p
    }

    #[test]
    fn fsync_variant_round_trips_and_leaves_no_tmp() {
        let path = tmp_path("fsync");
        let _ = std::fs::remove_file(&path);
        let v = Sample {
            version: 1,
            cursor: 700_003,
        };
        write_json_atomic_fsync(&path, &v).expect("write");

        let back: Sample = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
        assert_eq!(back, v);

        let tmp = {
            let mut t = path.clone();
            let name = path.file_name().unwrap().to_string_lossy().into_owned();
            t.set_file_name(format!("{name}.tmp"));
            t
        };
        assert!(!tmp.exists(), "tmp file must be renamed away");

        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn pretty_variant_round_trips_and_is_pretty_formatted() {
        let path = tmp_path("pretty");
        let _ = std::fs::remove_file(&path);
        let v = Sample {
            version: 1,
            cursor: 12_345,
        };
        write_json_pretty(&path, &v).expect("write");

        let raw = std::fs::read_to_string(&path).unwrap();
        assert!(
            raw.contains('\n'),
            "pretty output must be multi-line: {raw:?}"
        );
        let back: Sample = serde_json::from_str(&raw).unwrap();
        assert_eq!(back, v);

        let tmp = path.with_extension("json.tmp");
        assert!(!tmp.exists(), "tmp file must be renamed away");

        let _ = std::fs::remove_file(&path);
    }
}
