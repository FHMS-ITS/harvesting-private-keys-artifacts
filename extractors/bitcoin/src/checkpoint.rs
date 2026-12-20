use anyhow::{Context, Result};
use bitcoin::hashes::Hash;
use bitcoin::{OutPoint, ScriptBuf, Txid};
use std::fs::File;
use std::io::{BufReader, BufWriter, Write};
use std::path::Path;

use crate::utxo::{Utxo, UtxoSet};

pub fn save(utxo: &UtxoSet, path: &Path) -> Result<u64> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).with_context(|| format!("mkdir {}", parent.display()))?;
    }
    let tmp = path.with_extension("bin.tmp");
    let file = File::create(&tmp).with_context(|| format!("create {}", tmp.display()))?;
    let mut w = BufWriter::with_capacity(64 << 20, file);

    let total = utxo.map.len() as u64;
    bincode::serialize_into(&mut w, &total).context("write utxo count")?;

    let mut written = 0u64;
    for entry in utxo.map.iter() {
        let op = entry.key();
        let u = entry.value();
        let op_bytes: [u8; 32] = op.txid.to_byte_array();
        let op_ser = (op_bytes, op.vout);
        let u_ser = (u.script.to_bytes(), u.value);
        bincode::serialize_into(&mut w, &op_ser).context("write outpoint")?;
        bincode::serialize_into(&mut w, &u_ser).context("write utxo value")?;
        written += 1;
    }
    w.flush().context("flush utxo")?;
    let file = w.into_inner().context("unwrap bufwriter")?;
    file.sync_all().context("fsync utxo")?;
    drop(file);
    std::fs::rename(&tmp, path)
        .with_context(|| format!("rename {} -> {}", tmp.display(), path.display()))?;
    Ok(written)
}

pub fn load(utxo: &UtxoSet, path: &Path) -> Result<u64> {
    let file = File::open(path).with_context(|| format!("open {}", path.display()))?;
    let mut r = BufReader::with_capacity(64 << 20, file);

    let total: u64 = bincode::deserialize_from(&mut r).context("read utxo count")?;
    for i in 0..total {
        let (tx_bytes, vout): ([u8; 32], u32) =
            bincode::deserialize_from(&mut r).with_context(|| format!("read outpoint at i={i}"))?;
        let (script_bytes, value): (Vec<u8>, u64) =
            bincode::deserialize_from(&mut r).with_context(|| format!("read utxo at i={i}"))?;
        let txid = Txid::from_byte_array(tx_bytes);
        let op = OutPoint { txid, vout };
        utxo.map.insert(
            op,
            Utxo {
                script: ScriptBuf::from_bytes(script_bytes),
                value,
            },
        );
    }
    Ok(total)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::utxo::{Utxo, UtxoSet};
    use bitcoin::hashes::Hash;
    use bitcoin::{OutPoint, ScriptBuf, Txid};
    use std::fs::OpenOptions;
    use tempfile::TempDir;

    fn make_set() -> UtxoSet {
        let utxos = UtxoSet::with_capacity(4);
        utxos.map.insert(
            OutPoint {
                txid: Txid::from_byte_array([1u8; 32]),
                vout: 0,
            },
            Utxo {
                script: ScriptBuf::from_bytes(vec![0x76, 0xa9, 0x14]),
                value: 1_000,
            },
        );
        utxos.map.insert(
            OutPoint {
                txid: Txid::from_byte_array([2u8; 32]),
                vout: 7,
            },
            Utxo {
                script: ScriptBuf::from_bytes(vec![0x00, 0x14]),
                value: 50_000,
            },
        );
        utxos
    }

    #[test]
    fn round_trip() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("utxo.bin");

        let original = make_set();
        let written = save(&original, &path).unwrap();
        assert_eq!(written, 2);

        let loaded = UtxoSet::with_capacity(4);
        let read = load(&loaded, &path).unwrap();
        assert_eq!(read, 2);
        assert_eq!(loaded.map.len(), 2);

        for entry in original.map.iter() {
            let got = loaded.map.get(entry.key()).expect("key missing after load");
            assert_eq!(got.script, entry.value().script);
            assert_eq!(got.value, entry.value().value);
        }
    }

    #[test]
    fn round_trip_empty() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("empty.bin");
        let utxos = UtxoSet::with_capacity(0);
        assert_eq!(save(&utxos, &path).unwrap(), 0);
        let loaded = UtxoSet::with_capacity(0);
        assert_eq!(load(&loaded, &path).unwrap(), 0);
        assert_eq!(loaded.map.len(), 0);
    }

    #[test]
    fn load_truncated_is_err() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("trunc.bin");

        save(&make_set(), &path).unwrap();

        let file = OpenOptions::new().write(true).open(&path).unwrap();
        file.set_len(4).unwrap();
        drop(file);

        let loaded = UtxoSet::with_capacity(4);
        assert!(
            load(&loaded, &path).is_err(),
            "truncated file should return Err"
        );
    }
}
