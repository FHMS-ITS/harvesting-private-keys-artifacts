use anyhow::{bail, Result};

pub fn read_u32_le(buf: &[u8], off: usize) -> Result<u32> {
    if off + 4 > buf.len() {
        bail!("read_u32_le: out of bounds: {}+4 > {}", off, buf.len());
    }
    Ok(u32::from_le_bytes([
        buf[off],
        buf[off + 1],
        buf[off + 2],
        buf[off + 3],
    ]))
}

pub fn read_u64_le(buf: &[u8], off: usize) -> Result<u64> {
    if off + 8 > buf.len() {
        bail!("read_u64_le: out of bounds: {}+8 > {}", off, buf.len());
    }
    let mut a = [0u8; 8];
    a.copy_from_slice(&buf[off..off + 8]);
    Ok(u64::from_le_bytes(a))
}

pub fn read_len_prefixed_u32(buf: &[u8], off: usize) -> Result<(&[u8], usize)> {
    let len = read_u32_le(buf, off)? as usize;
    let beg = off + 4;
    let end = beg
        .checked_add(len)
        .ok_or_else(|| anyhow::anyhow!("read_len_prefixed_u32: length overflow"))?;
    if end > buf.len() {
        bail!(
            "read_len_prefixed_u32: out of bounds: {} > {}",
            end,
            buf.len()
        );
    }
    Ok((&buf[beg..end], end))
}

pub fn iter_len_prefixed_u32(buf: &[u8]) -> Result<Vec<&[u8]>> {
    let mut out = Vec::new();
    let mut off = 0;
    while off < buf.len() {
        let (item, next) = read_len_prefixed_u32(buf, off)?;
        out.push(item);
        off = next;
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn len_prefixed_roundtrip() {
        let buf = [2, 0, 0, 0, b'a', b'b', 3, 0, 0, 0, b'c', b'd', b'e'];
        let items = iter_len_prefixed_u32(&buf).unwrap();
        assert_eq!(items, vec![b"ab".as_ref(), b"cde".as_ref()]);
    }

    #[test]
    fn truncated_element_errors() {
        let buf = [5, 0, 0, 0, b'a', b'b'];
        assert!(iter_len_prefixed_u32(&buf).is_err());
    }

    #[test]
    fn u32_oob_errors() {
        assert!(read_u32_le(&[1, 2, 3], 0).is_err());
    }
}
