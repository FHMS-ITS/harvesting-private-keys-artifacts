use anyhow::{Context, Result};
use std::fs::{File, OpenOptions};
use std::io::{BufWriter, Write};
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};

use crate::types::OrphanRecord;

pub struct OrphanSink {
    writer: BufWriter<File>,
    counters: OrphanCounters,
}

#[derive(Default)]
pub struct OrphanCounters {
    pub total: AtomicU64,
    pub missing_prevout: AtomicU64,
    pub no_candidate_verified: AtomicU64,
    pub sighash_error: AtomicU64,
    pub bad_der: AtomicU64,
    pub bad_schnorr_sig: AtomicU64,
    pub invalid_hashtype: AtomicU64,
    pub non_tapscript_leaf: AtomicU64,
    pub no_sig_on_script_path: AtomicU64,
    pub empty_witness: AtomicU64,
    pub empty_p2sh_scriptsig: AtomicU64,
    pub empty_p2wsh_witness: AtomicU64,
    pub malformed_p2wpkh_witness: AtomicU64,
    pub other: AtomicU64,
}

impl OrphanSink {
    pub fn open(path: &Path) -> Result<Self> {
        let f = OpenOptions::new()
            .create(true)
            .append(true)
            .open(path)
            .with_context(|| format!("open orphan sink {}", path.display()))?;
        Ok(Self {
            writer: BufWriter::with_capacity(8 << 20, f),
            counters: OrphanCounters::default(),
        })
    }

    pub fn counters(&self) -> &OrphanCounters {
        &self.counters
    }

    pub fn write(&mut self, o: &OrphanRecord) -> Result<()> {
        self.counters.bump(o.reason);
        let line = serde_json::to_string(o)
            .with_context(|| format!("encode orphan reason={}", o.reason))?;
        self.writer
            .write_all(line.as_bytes())
            .context("write orphan line")?;
        self.writer
            .write_all(b"\n")
            .context("write orphan newline")?;
        Ok(())
    }

    pub fn flush(&mut self) -> Result<()> {
        self.writer.flush().context("flush orphan sink")
    }
}

impl OrphanCounters {
    pub fn bump(&self, reason: &str) {
        self.total.fetch_add(1, Ordering::Relaxed);
        let c = match reason {
            "missing_prevout" => &self.missing_prevout,
            "no_candidate_verified" => &self.no_candidate_verified,
            "sighash_error" => &self.sighash_error,
            "bad_der" => &self.bad_der,
            "bad_schnorr_sig" => &self.bad_schnorr_sig,
            "invalid_hashtype" => &self.invalid_hashtype,
            "non_tapscript_leaf" => &self.non_tapscript_leaf,
            "no_sig_on_script_path" => &self.no_sig_on_script_path,
            "empty_witness" => &self.empty_witness,
            "empty_p2sh_scriptsig" => &self.empty_p2sh_scriptsig,
            "empty_p2wsh_witness" => &self.empty_p2wsh_witness,
            "malformed_p2wpkh_witness" => &self.malformed_p2wpkh_witness,
            _ => &self.other,
        };
        c.fetch_add(1, Ordering::Relaxed);
    }

    pub fn snapshot(&self) -> Vec<(&'static str, u64)> {
        vec![
            ("total", self.total.load(Ordering::Relaxed)),
            (
                "missing_prevout",
                self.missing_prevout.load(Ordering::Relaxed),
            ),
            (
                "no_candidate_verified",
                self.no_candidate_verified.load(Ordering::Relaxed),
            ),
            ("sighash_error", self.sighash_error.load(Ordering::Relaxed)),
            ("bad_der", self.bad_der.load(Ordering::Relaxed)),
            (
                "bad_schnorr_sig",
                self.bad_schnorr_sig.load(Ordering::Relaxed),
            ),
            (
                "invalid_hashtype",
                self.invalid_hashtype.load(Ordering::Relaxed),
            ),
            (
                "non_tapscript_leaf",
                self.non_tapscript_leaf.load(Ordering::Relaxed),
            ),
            (
                "no_sig_on_script_path",
                self.no_sig_on_script_path.load(Ordering::Relaxed),
            ),
            ("empty_witness", self.empty_witness.load(Ordering::Relaxed)),
            (
                "empty_p2sh_scriptsig",
                self.empty_p2sh_scriptsig.load(Ordering::Relaxed),
            ),
            (
                "empty_p2wsh_witness",
                self.empty_p2wsh_witness.load(Ordering::Relaxed),
            ),
            (
                "malformed_p2wpkh_witness",
                self.malformed_p2wpkh_witness.load(Ordering::Relaxed),
            ),
            ("other", self.other.load(Ordering::Relaxed)),
        ]
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    fn orphan(reason: &'static str) -> OrphanRecord {
        OrphanRecord {
            txid: "deadbeef".into(),
            input_idx: 0,
            blk: 1,
            t: 1,
            sp: 17,
            ht: -1,
            r: String::new(),
            s: String::new(),
            reason,
            candidates: vec![],
            spk_hex: String::new(),
            script_sig_hex: String::new(),
            witness_hex: vec![],
            h_tried: vec![],
        }
    }

    #[test]
    fn counts_bump_per_reason() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("orphans.jsonl");
        let mut s = OrphanSink::open(&path).unwrap();
        s.write(&orphan("missing_prevout")).unwrap();
        s.write(&orphan("missing_prevout")).unwrap();
        s.write(&orphan("no_candidate_verified")).unwrap();
        s.write(&orphan("brand_new_reason")).unwrap();
        s.flush().unwrap();

        let snap: std::collections::HashMap<_, _> = s.counters().snapshot().into_iter().collect();
        assert_eq!(snap["total"], 4);
        assert_eq!(snap["missing_prevout"], 2);
        assert_eq!(snap["no_candidate_verified"], 1);
        assert_eq!(snap["other"], 1);

        let contents = std::fs::read_to_string(&path).unwrap();
        assert_eq!(contents.lines().count(), 4);
    }
}
