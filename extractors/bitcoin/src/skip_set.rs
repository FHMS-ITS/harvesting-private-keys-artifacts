use std::fs::File;
use std::path::Path;

use anyhow::{bail, Context, Result};
use memmap2::Mmap;
use sha2::{Digest, Sha256};

pub const IDENTITY_WIDTH: usize = 16;

const SCALAR_BYTES: usize = 32;

const MAGIC: &[u8; 8] = b"BNSKIP01";
const VERSION: u32 = 1;
const HEADER_LEN: usize = 24;

pub fn identity_hash(q: &[u8], r: &[u8], msg_hash: &[u8]) -> Result<[u8; IDENTITY_WIDTH]> {
    if q.is_empty() {
        bail!("skipset: empty pubkey Q");
    }
    if msg_hash.len() != SCALAR_BYTES {
        bail!(
            "skipset: msg_hash must be {SCALAR_BYTES} bytes, got {}",
            msg_hash.len()
        );
    }
    let r32 = normalize_scalar(r)?;
    let mut hasher = Sha256::new();
    hasher.update(q);
    hasher.update(r32);
    hasher.update(msg_hash);
    let sum = hasher.finalize();
    let mut out = [0u8; IDENTITY_WIDTH];
    out.copy_from_slice(&sum[..IDENTITY_WIDTH]);
    Ok(out)
}

fn normalize_scalar(b: &[u8]) -> Result<[u8; SCALAR_BYTES]> {
    let start = b.iter().position(|&x| x != 0).unwrap_or(b.len());
    let sig = &b[start..];
    if sig.len() > SCALAR_BYTES {
        bail!(
            "skipset: scalar exceeds {SCALAR_BYTES} bytes ({} significant)",
            sig.len()
        );
    }
    let mut out = [0u8; SCALAR_BYTES];
    out[SCALAR_BYTES - sig.len()..].copy_from_slice(sig);
    Ok(out)
}

pub struct SkipSet {
    mmap: Mmap,
    count: usize,
}

impl SkipSet {
    pub fn load(path: &Path) -> Result<Self> {
        let file = File::open(path).with_context(|| format!("open skip-set {}", path.display()))?;
        let mmap = unsafe { Mmap::map(&file) }
            .with_context(|| format!("mmap skip-set {}", path.display()))?;
        if mmap.len() < HEADER_LEN {
            bail!(
                "skip-set {}: file shorter than {HEADER_LEN}-byte header ({} bytes)",
                path.display(),
                mmap.len()
            );
        }
        if &mmap[0..8] != MAGIC {
            bail!(
                "skip-set {}: bad magic {:?}, want {:?}",
                path.display(),
                &mmap[0..8],
                MAGIC
            );
        }
        let version = u32::from_le_bytes(mmap[8..12].try_into().expect("4 bytes"));
        if version != VERSION {
            bail!(
                "skip-set {}: unsupported version {version}, want {VERSION}",
                path.display()
            );
        }
        let width = u32::from_le_bytes(mmap[12..16].try_into().expect("4 bytes")) as usize;
        if width != IDENTITY_WIDTH {
            bail!(
                "skip-set {}: entry width {width}, want {IDENTITY_WIDTH}",
                path.display()
            );
        }
        let count = u64::from_le_bytes(mmap[16..24].try_into().expect("8 bytes")) as usize;
        let want_len = HEADER_LEN
            .checked_add(
                count
                    .checked_mul(IDENTITY_WIDTH)
                    .context("skip-set count overflow")?,
            )
            .context("skip-set length overflow")?;
        if mmap.len() != want_len {
            bail!(
                "skip-set {}: length {} != header-implied {want_len} (count {count})",
                path.display(),
                mmap.len()
            );
        }
        Ok(SkipSet { mmap, count })
    }

    pub fn len(&self) -> usize {
        self.count
    }

    pub fn is_empty(&self) -> bool {
        self.count == 0
    }

    fn entry(&self, i: usize) -> &[u8] {
        let off = HEADER_LEN + i * IDENTITY_WIDTH;
        &self.mmap[off..off + IDENTITY_WIDTH]
    }

    pub fn contains(&self, id: &[u8; IDENTITY_WIDTH]) -> bool {
        let mut lo = 0usize;
        let mut hi = self.count;
        while lo < hi {
            let mid = lo + (hi - lo) / 2;
            match self.entry(mid).cmp(id.as_slice()) {
                std::cmp::Ordering::Less => lo = mid + 1,
                std::cmp::Ordering::Greater => hi = mid,
                std::cmp::Ordering::Equal => return true,
            }
        }
        false
    }
}

#[cfg(test)]
pub(crate) fn write_set_file(path: &Path, ids: &[[u8; IDENTITY_WIDTH]]) -> Result<()> {
    use std::io::Write;
    let mut f = File::create(path)?;
    f.write_all(MAGIC)?;
    f.write_all(&VERSION.to_le_bytes())?;
    f.write_all(&(IDENTITY_WIDTH as u32).to_le_bytes())?;
    f.write_all(&(ids.len() as u64).to_le_bytes())?;
    for id in ids {
        f.write_all(id)?;
    }
    f.flush()?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const GOLDEN: &str = "9f3cba5d4e9e5e18b55b337ef1a31eb6";
    const Q_HEX: &str = "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798";
    const R_HEX: &str = "0000000000000000000000000000000000000000000000000000000000000001";
    const H_HEX: &str = "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff";

    #[test]
    fn golden_vector() {
        let q = hex::decode(Q_HEX).unwrap();
        let r = hex::decode(R_HEX).unwrap();
        let h = hex::decode(H_HEX).unwrap();
        let id = identity_hash(&q, &r, &h).unwrap();
        assert_eq!(
            hex::encode(id),
            GOLDEN,
            "Rust identity must match Go's golden vector"
        );
    }

    #[test]
    fn r_normalization_matches() {
        let q = hex::decode(Q_HEX).unwrap();
        let h = hex::decode(H_HEX).unwrap();
        let padded = identity_hash(&q, &hex::decode(R_HEX).unwrap(), &h).unwrap();
        let unpadded = identity_hash(&q, &[0x01], &h).unwrap();
        assert_eq!(
            padded, unpadded,
            "leading-zero-stripped r must normalize equal"
        );
    }

    #[test]
    fn rejects_malformed_inputs() {
        let q = hex::decode(Q_HEX).unwrap();
        let h = hex::decode(H_HEX).unwrap();
        assert!(identity_hash(&[], &[0x01], &h).is_err(), "empty Q");
        assert!(
            identity_hash(&q, &[0x01], &h[..31]).is_err(),
            "short msg_hash"
        );
        assert!(identity_hash(&q, &[1u8; 33], &h).is_err(), "over-wide r");
    }

    fn id16(b: u8) -> [u8; IDENTITY_WIDTH] {
        [b; IDENTITY_WIDTH]
    }

    #[test]
    fn loads_and_binary_searches() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("valid.skipset");
        let ids = [id16(0x10), id16(0x40), id16(0x40 + 1), id16(0xf0)];
        write_set_file(&path, &ids).unwrap();

        let set = SkipSet::load(&path).unwrap();
        assert_eq!(set.len(), 4);
        assert!(!set.is_empty());
        for id in &ids {
            assert!(set.contains(id), "missing present id {id:?}");
        }
        assert!(!set.contains(&id16(0x00)));
        assert!(!set.contains(&id16(0x20)));
        assert!(!set.contains(&id16(0xff)));
    }

    #[test]
    fn empty_set_loads() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("empty.skipset");
        write_set_file(&path, &[]).unwrap();
        let set = SkipSet::load(&path).unwrap();
        assert!(set.is_empty());
        assert!(!set.contains(&id16(0x10)));
    }

    #[test]
    fn load_fails_loud_on_corruption() {
        let dir = tempfile::tempdir().unwrap();
        let good = dir.path().join("good.skipset");
        write_set_file(&good, &[id16(0x01), id16(0x02)]).unwrap();
        let bytes = std::fs::read(&good).unwrap();

        let write_bytes = |name: &str, b: &[u8]| {
            let p = dir.path().join(name);
            std::fs::write(&p, b).unwrap();
            p
        };

        assert!(SkipSet::load(&write_bytes("short.bin", &bytes[..HEADER_LEN - 1])).is_err());
        let mut bad_magic = bytes.clone();
        bad_magic[0] = b'X';
        assert!(SkipSet::load(&write_bytes("magic.bin", &bad_magic)).is_err());
        let mut bad_ver = bytes.clone();
        bad_ver[8] = 2;
        assert!(SkipSet::load(&write_bytes("ver.bin", &bad_ver)).is_err());
        let mut bad_width = bytes.clone();
        bad_width[12] = 15;
        assert!(SkipSet::load(&write_bytes("width.bin", &bad_width)).is_err());
        let mut long = bytes.clone();
        long.push(0xff);
        assert!(SkipSet::load(&write_bytes("long.bin", &long)).is_err());
        assert!(SkipSet::load(&write_bytes("trunc.bin", &bytes[..bytes.len() - 1])).is_err());
    }
}
