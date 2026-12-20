use crate::reader::{read_u32_le, read_u64_le};
use anyhow::{bail, Context, Result};

pub const APK_SIG_BLOCK_MAGIC: &[u8; 16] = b"APK Sig Block 42";

pub const ID_V2: u32 = 0x7109_871A;
pub const ID_V3: u32 = 0xF053_68C0;
pub const ID_V31: u32 = 0x1B93_AD61;

const EOCD_SIG: [u8; 4] = [0x50, 0x4B, 0x05, 0x06];
const EOCD_MIN_LEN: usize = 22;
const ZIP_MAX_COMMENT: usize = 65535;

#[derive(Debug, Clone)]
pub struct IdValuePair<'a> {
    pub id: u32,
    pub value: &'a [u8],
}

pub fn find_signing_block_pairs(apk: &[u8]) -> Result<Option<&[u8]>> {
    let cd_offset = find_eocd_cd_offset(apk).context("locate central directory")?;
    if cd_offset < 24 || cd_offset > apk.len() {
        bail!("find_signing_block_pairs: implausible central-directory offset {cd_offset}");
    }
    let magic_off = cd_offset - 16;
    if &apk[magic_off..cd_offset] != APK_SIG_BLOCK_MAGIC {
        return Ok(None);
    }
    let size2 = read_u64_le(apk, cd_offset - 24)? as usize;
    let block_start = cd_offset.checked_sub(8 + size2).ok_or_else(|| {
        anyhow::anyhow!("find_signing_block_pairs: block size {size2} underflows the file")
    })?;
    let size1 = read_u64_le(apk, block_start)? as usize;
    if size1 != size2 {
        bail!("find_signing_block_pairs: size mismatch (head={size1}, tail={size2})");
    }
    Ok(Some(&apk[block_start + 8..cd_offset - 24]))
}

fn find_eocd_cd_offset(apk: &[u8]) -> Result<usize> {
    if apk.len() < EOCD_MIN_LEN {
        bail!("find_eocd_cd_offset: file too small ({} bytes)", apk.len());
    }
    let max_start = apk.len() - EOCD_MIN_LEN;
    let min_start = apk.len().saturating_sub(EOCD_MIN_LEN + ZIP_MAX_COMMENT);
    for i in (min_start..=max_start).rev() {
        if apk[i..i + 4] == EOCD_SIG {
            return Ok(read_u32_le(apk, i + 16)? as usize);
        }
    }
    bail!("find_eocd_cd_offset: no EOCD record found")
}

pub fn iter_id_value_pairs(pairs: &[u8]) -> Result<Vec<IdValuePair<'_>>> {
    let mut out = Vec::new();
    let mut off = 0;
    let n = pairs.len();
    while off < n {
        let pair_len = read_u64_le(pairs, off)? as usize;
        if pair_len < 4 {
            bail!("iter_id_value_pairs: pair length {pair_len} < 4 at offset {off}");
        }
        let beg = off + 8;
        let end = beg
            .checked_add(pair_len)
            .ok_or_else(|| anyhow::anyhow!("iter_id_value_pairs: length overflow"))?;
        if end > n {
            bail!("iter_id_value_pairs: pair extends past region ({end} > {n})");
        }
        let id = read_u32_le(pairs, beg)?;
        out.push(IdValuePair {
            id,
            value: &pairs[beg + 4..end],
        });
        off = end;
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn iter_pairs_parses_two() {
        let mut buf = Vec::new();
        buf.extend_from_slice(&6u64.to_le_bytes());
        buf.extend_from_slice(&0x11u32.to_le_bytes());
        buf.extend_from_slice(b"ab");
        buf.extend_from_slice(&4u64.to_le_bytes());
        buf.extend_from_slice(&0x22u32.to_le_bytes());

        let pairs = iter_id_value_pairs(&buf).unwrap();
        assert_eq!(pairs.len(), 2);
        assert_eq!(pairs[0].id, 0x11);
        assert_eq!(pairs[0].value, b"ab");
        assert_eq!(pairs[1].id, 0x22);
        assert!(pairs[1].value.is_empty());
    }

    #[test]
    fn iter_pairs_rejects_short_pair_len() {
        let mut buf = Vec::new();
        buf.extend_from_slice(&3u64.to_le_bytes());
        buf.extend_from_slice(&[0, 0, 0]);
        assert!(iter_id_value_pairs(&buf).is_err());
    }

    #[test]
    fn missing_eocd_errors() {
        assert!(find_signing_block_pairs(&[0u8; 100]).is_err());
    }
}
