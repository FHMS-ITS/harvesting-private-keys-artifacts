#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum CborError {
    #[error("truncated CBOR at offset {0}")]
    Truncated(usize),
    #[error("reserved additional-info {info} at offset {offset}")]
    Reserved { info: u8, offset: usize },
    #[error("expected a CBOR array at offset {offset}, found major type {major_type}")]
    NotArray { offset: usize, major_type: u8 },
    #[error("empty CBOR array: no first element to slice")]
    EmptyArray,
    #[error("indefinite-length map missing its value at offset {0}")]
    IndefMapMissingValue(usize),
    #[error("expected a definite-length CBOR array to index, found indefinite at offset {0}")]
    IndefiniteArray(usize),
    #[error("CBOR array element index {index} out of range (array length {len})")]
    IndexOutOfRange { index: usize, len: u64 },
}

const BREAK: u8 = 0xff;

fn head(buf: &[u8], off: usize) -> Result<(u8, u8, Option<u64>, usize), CborError> {
    let ib = *buf.get(off).ok_or(CborError::Truncated(off))?;
    let major_type = ib >> 5;
    let ai = ib & 0x1f;
    let off = off + 1;
    match ai {
        0..=23 => Ok((major_type, ai, Some(ai as u64), off)),
        24..=27 => {
            let nbytes = 1usize << (ai - 24);
            let end = off.checked_add(nbytes).ok_or(CborError::Truncated(off))?;
            let slice = buf.get(off..end).ok_or(CborError::Truncated(off))?;
            let mut value: u64 = 0;
            for &b in slice {
                value = (value << 8) | b as u64;
            }
            Ok((major_type, ai, Some(value), end))
        }
        31 => Ok((major_type, ai, None, off)),
        _ => Err(CborError::Reserved {
            info: ai,
            offset: off - 1,
        }),
    }
}

fn peek(buf: &[u8], off: usize) -> Result<u8, CborError> {
    buf.get(off).copied().ok_or(CborError::Truncated(off))
}

pub fn skip(buf: &[u8], off: usize) -> Result<usize, CborError> {
    let (major_type, ai, value, mut off) = head(buf, off)?;
    match major_type {
        0 | 1 | 7 => Ok(off),
        2 | 3 => {
            if ai == 31 {
                while peek(buf, off)? != BREAK {
                    off = skip(buf, off)?;
                }
                Ok(off + 1)
            } else {
                let len = value.expect("definite string has a length") as usize;
                let end = off.checked_add(len).ok_or(CborError::Truncated(off))?;
                if end > buf.len() {
                    return Err(CborError::Truncated(off));
                }
                Ok(end)
            }
        }
        4 => {
            if ai == 31 {
                while peek(buf, off)? != BREAK {
                    off = skip(buf, off)?;
                }
                Ok(off + 1)
            } else {
                let n = value.expect("definite array has a length");
                for _ in 0..n {
                    off = skip(buf, off)?;
                }
                Ok(off)
            }
        }
        5 => {
            if ai == 31 {
                while peek(buf, off)? != BREAK {
                    off = skip(buf, off)?;
                    if peek(buf, off)? == BREAK {
                        return Err(CborError::IndefMapMissingValue(off));
                    }
                    off = skip(buf, off)?;
                }
                Ok(off + 1)
            } else {
                let n = value.expect("definite map has a length");
                for _ in 0..(2 * n) {
                    off = skip(buf, off)?;
                }
                Ok(off)
            }
        }
        6 => skip(buf, off),
        _ => unreachable!("CBOR major type is 3 bits (0..=7)"),
    }
}

pub fn first_array_element(buf: &[u8]) -> Result<&[u8], CborError> {
    let (major_type, ai, value, after_head) = head(buf, 0)?;
    if major_type != 4 {
        return Err(CborError::NotArray {
            offset: 0,
            major_type,
        });
    }
    if ai == 31 {
        if peek(buf, after_head)? == BREAK {
            return Err(CborError::EmptyArray);
        }
    } else if value == Some(0) {
        return Err(CborError::EmptyArray);
    }
    let end = skip(buf, after_head)?;
    Ok(&buf[after_head..end])
}

pub fn nth_array_element(buf: &[u8], n: usize) -> Result<&[u8], CborError> {
    let (major_type, ai, value, mut off) = head(buf, 0)?;
    if major_type != 4 {
        return Err(CborError::NotArray {
            offset: 0,
            major_type,
        });
    }
    if ai == 31 {
        return Err(CborError::IndefiniteArray(0));
    }
    let len = value.expect("definite array has a length");
    if (n as u64) >= len {
        return Err(CborError::IndexOutOfRange { index: n, len });
    }
    for _ in 0..n {
        off = skip(buf, off)?;
    }
    let end = skip(buf, off)?;
    Ok(&buf[off..end])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn skip_consumes_each_scalar_type_exactly() {
        assert_eq!(skip(&[0x17], 0), Ok(1));
        assert_eq!(skip(&[0x18, 0x17], 0), Ok(2));
        assert_eq!(skip(&[0x43, 0xaa, 0xbb, 0xcc], 0), Ok(4));
        assert_eq!(skip(&[0x80], 0), Ok(1));
        assert_eq!(skip(&[0xf9, 0x7e, 0x00], 0), Ok(3));
    }

    #[test]
    fn skip_handles_nested_and_indefinite() {
        assert_eq!(skip(&[0x82, 0x01, 0x82, 0x02, 0x03], 0), Ok(5));
        assert_eq!(skip(&[0x9f, 0x01, 0x02, 0xff], 0), Ok(4));
        assert_eq!(skip(&[0xbf, 0x00, 0x01, 0xff], 0), Ok(4));
        assert_eq!(skip(&[0xd8, 0x18, 0x42, 0xaa, 0xbb], 0), Ok(5));
    }

    #[test]
    fn truncated_input_fails_loud() {
        assert!(matches!(
            skip(&[0x43, 0xaa], 0),
            Err(CborError::Truncated(_))
        ));
        assert!(matches!(
            skip(&[0x19, 0x00], 0),
            Err(CborError::Truncated(_))
        ));
        assert!(matches!(
            skip(&[0x1c], 0),
            Err(CborError::Reserved { info: 28, .. })
        ));
    }

    #[test]
    fn first_array_element_slices_verbatim() {
        let buf = [0x82, 0x9f, 0x01, 0x02, 0xff, 0x18, 0x17];
        let first = first_array_element(&buf).expect("first element");
        assert_eq!(first, &[0x9f, 0x01, 0x02, 0xff], "verbatim, not re-encoded");
    }

    #[test]
    fn first_array_element_rejects_non_array_and_empty() {
        assert!(matches!(
            first_array_element(&[0x01]),
            Err(CborError::NotArray { .. })
        ));
        assert_eq!(first_array_element(&[0x80]), Err(CborError::EmptyArray));
        assert_eq!(
            first_array_element(&[0x9f, 0xff]),
            Err(CborError::EmptyArray)
        );
    }

    #[test]
    fn first_array_element_on_a_header_like_shape() {
        let header_body = [0x82, 0x19, 0x10, 0x92, 0x42, 0x00, 0x11];
        let body_sig = [0x42, 0xaa, 0xbb];
        let mut header = vec![0x82];
        header.extend_from_slice(&header_body);
        header.extend_from_slice(&body_sig);

        let first = first_array_element(&header).expect("header_body");
        assert_eq!(first, &header_body, "exact header_body bytes");
    }

    #[test]
    fn nth_array_element_slices_each_index_verbatim() {
        let buf = [0x83, 0x01, 0x9f, 0x01, 0x02, 0xff, 0x18, 0x17];
        assert_eq!(nth_array_element(&buf, 0).unwrap(), &[0x01]);
        assert_eq!(
            nth_array_element(&buf, 1).unwrap(),
            &[0x9f, 0x01, 0x02, 0xff],
            "verbatim indefinite member"
        );
        assert_eq!(nth_array_element(&buf, 2).unwrap(), &[0x18, 0x17]);
    }

    #[test]
    fn nth_array_element_rejects_oob_indefinite_and_non_array() {
        let buf = [0x83, 0x01, 0x02, 0x03];
        assert!(matches!(
            nth_array_element(&buf, 3),
            Err(CborError::IndexOutOfRange { index: 3, len: 3 })
        ));
        assert!(matches!(
            nth_array_element(&[0x9f, 0x01, 0xff], 0),
            Err(CborError::IndefiniteArray(_))
        ));
        assert!(matches!(
            nth_array_element(&[0x01], 0),
            Err(CborError::NotArray { .. })
        ));
    }
}
