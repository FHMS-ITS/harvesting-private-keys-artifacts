use anyhow::{anyhow, bail, Result};
use curve_ops::Curve;
use num_bigint::BigUint;
use sha1::Sha1;
use sha2::{Digest, Sha224, Sha256, Sha384, Sha512};

use crate::armor::decode_block;
use crate::curve::curve_from_pgp_oid;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PgpHashAlgo {
    Sha1,
    Sha224,
    Sha256,
    Sha384,
    Sha512,
}

impl PgpHashAlgo {
    fn from_id(id: u8) -> Option<Self> {
        match id {
            2 => Some(Self::Sha1),
            8 => Some(Self::Sha256),
            9 => Some(Self::Sha384),
            10 => Some(Self::Sha512),
            11 => Some(Self::Sha224),
            _ => None,
        }
    }

    pub fn digest(&self, data: &[u8]) -> Vec<u8> {
        match self {
            Self::Sha1 => Sha1::digest(data).to_vec(),
            Self::Sha224 => Sha224::digest(data).to_vec(),
            Self::Sha256 => Sha256::digest(data).to_vec(),
            Self::Sha384 => Sha384::digest(data).to_vec(),
            Self::Sha512 => Sha512::digest(data).to_vec(),
        }
    }
}

#[derive(Debug, Clone)]
pub struct PgpSig {
    pub r: BigUint,
    pub s: BigUint,
    pub hash_algo: PgpHashAlgo,
    pub hash_suffix: Vec<u8>,
    pub hash_tag: [u8; 2],
    pub issuer: Option<String>,
}

pub enum PgpParse {
    Ecdsa(PgpSig),
    SkipNonEcdsa(u8),
    SkipV3,
}

pub fn parse_signature(armor: &str) -> Result<PgpParse> {
    let kind = if armor.contains("BEGIN PGP SIGNATURE") {
        "PGP SIGNATURE"
    } else {
        "PGP MESSAGE"
    };
    let data = decode_block(armor, kind)?;
    parse_signature_packet(&data)
}

pub fn parse_signature_packet(data: &[u8]) -> Result<PgpParse> {
    let mut pos = 0;
    let (tag, body_len) = read_packet_header(data, &mut pos)?;
    if tag != 2 {
        bail!("expected a signature packet (tag 2), got tag {tag}");
    }
    let body = data
        .get(pos..pos + body_len)
        .ok_or_else(|| anyhow!("signature packet body truncated"))?;
    let version = *body
        .first()
        .ok_or_else(|| anyhow!("empty signature body"))?;
    match version {
        4 => parse_v4_or_v5(body, false),
        5 => parse_v4_or_v5(body, true),
        3 => Ok(PgpParse::SkipV3),
        v => bail!("unsupported signature packet version {v}"),
    }
}

fn parse_v4_or_v5(body: &[u8], v5: bool) -> Result<PgpParse> {
    let mut pos = 1;
    let sig_type = read_u8(body, &mut pos)?;
    let pub_algo = read_u8(body, &mut pos)?;
    let hash_algo_id = read_u8(body, &mut pos)?;

    let hashed_len = if v5 {
        read_u32(body, &mut pos)? as usize
    } else {
        read_u16(body, &mut pos)? as usize
    };
    let hashed_subpackets = read_slice(body, &mut pos, hashed_len)?;

    let mut hash_suffix: Vec<u8> = Vec::new();
    let ver = if v5 { 5u8 } else { 4u8 };
    hash_suffix.extend_from_slice(&[ver, sig_type, pub_algo, hash_algo_id]);
    if v5 {
        hash_suffix.extend_from_slice(&(hashed_len as u32).to_be_bytes());
    } else {
        hash_suffix.extend_from_slice(&(hashed_len as u16).to_be_bytes());
    }
    hash_suffix.extend_from_slice(hashed_subpackets);
    let trailer_len = hash_suffix.len();
    hash_suffix.push(ver);
    hash_suffix.push(0xFF);
    if v5 {
        hash_suffix.extend_from_slice(&(trailer_len as u64).to_be_bytes());
    } else {
        hash_suffix.extend_from_slice(&(trailer_len as u32).to_be_bytes());
    }

    let unhashed_len = if v5 {
        read_u32(body, &mut pos)? as usize
    } else {
        read_u16(body, &mut pos)? as usize
    };
    let unhashed_subpackets = read_slice(body, &mut pos, unhashed_len)?;

    let hash_tag_slice = read_slice(body, &mut pos, 2)?;
    let hash_tag = [hash_tag_slice[0], hash_tag_slice[1]];

    if pub_algo != 19 {
        return Ok(PgpParse::SkipNonEcdsa(pub_algo));
    }
    let hash_algo = PgpHashAlgo::from_id(hash_algo_id)
        .ok_or_else(|| anyhow!("unsupported PGP hash algorithm id {hash_algo_id}"))?;

    let r = read_mpi(body, &mut pos)?;
    let s = read_mpi(body, &mut pos)?;

    let issuer = find_issuer(unhashed_subpackets).or_else(|| find_issuer(hashed_subpackets));

    Ok(PgpParse::Ecdsa(PgpSig {
        r,
        s,
        hash_algo,
        hash_suffix,
        hash_tag,
        issuer,
    }))
}

#[derive(Debug, Clone)]
pub struct PgpPubkey {
    pub key_id: String,
    pub curve: Curve,
    pub q_uncompressed: Vec<u8>,
}

pub fn parse_public_key_block(armor: &str) -> Result<Vec<PgpPubkey>> {
    let data = decode_block(armor, "PGP PUBLIC KEY BLOCK")?;
    let mut out = Vec::new();
    let mut pos = 0;
    while pos < data.len() {
        let (tag, body_len) = read_packet_header(&data, &mut pos)?;
        let body = data
            .get(pos..pos + body_len)
            .ok_or_else(|| anyhow!("public key packet body truncated"))?;
        pos += body_len;
        if tag == 6 || tag == 14 {
            if let Some(pk) = parse_ecdsa_pubkey_packet(body) {
                out.push(pk);
            }
        }
    }
    Ok(out)
}

fn parse_ecdsa_pubkey_packet(body: &[u8]) -> Option<PgpPubkey> {
    let mut pos = 0;
    if read_u8(body, &mut pos).ok()? != 4 {
        return None;
    }
    pos += 4;
    if read_u8(body, &mut pos).ok()? != 19 {
        return None;
    }
    let oid_len = read_u8(body, &mut pos).ok()? as usize;
    let oid = read_slice(body, &mut pos, oid_len).ok()?;
    let curve = curve_from_pgp_oid(oid)?;
    let bits = read_u16(body, &mut pos).ok()? as usize;
    let nbytes = bits.div_ceil(8);
    let q = read_slice(body, &mut pos, nbytes).ok()?;
    if q.first() != Some(&0x04) {
        return None;
    }
    let key_id = key_id_from_v4_packet(body);
    Some(PgpPubkey {
        key_id,
        curve,
        q_uncompressed: q.to_vec(),
    })
}

fn key_id_from_v4_packet(body: &[u8]) -> String {
    let mut h = Sha1::new();
    let len = body.len() as u16;
    h.update([0x99, (len >> 8) as u8, len as u8]);
    h.update(body);
    let fp = h.finalize();
    hex_upper(&fp[fp.len() - 8..])
}

fn read_packet_header(data: &[u8], pos: &mut usize) -> Result<(u8, usize)> {
    let tag_byte = read_u8(data, pos)?;
    if tag_byte & 0x80 == 0 {
        bail!("not an OpenPGP packet (high bit clear in tag 0x{tag_byte:02x})");
    }
    if tag_byte & 0x40 != 0 {
        let tag = tag_byte & 0x3f;
        let l0 = read_u8(data, pos)?;
        let len = if l0 < 192 {
            l0 as usize
        } else if l0 < 224 {
            let l1 = read_u8(data, pos)?;
            ((l0 as usize - 192) << 8) + l1 as usize + 192
        } else if l0 == 255 {
            read_u32(data, pos)? as usize
        } else {
            bail!("partial-length packets are not supported");
        };
        Ok((tag, len))
    } else {
        let tag = (tag_byte & 0x3c) >> 2;
        let len = match tag_byte & 0x03 {
            0 => read_u8(data, pos)? as usize,
            1 => read_u16(data, pos)? as usize,
            2 => read_u32(data, pos)? as usize,
            _ => bail!("indeterminate-length packets are not supported"),
        };
        Ok((tag, len))
    }
}

fn read_mpi(data: &[u8], pos: &mut usize) -> Result<BigUint> {
    let bits = read_u16(data, pos)? as usize;
    let nbytes = bits.div_ceil(8);
    let bytes = read_slice(data, pos, nbytes)?;
    Ok(BigUint::from_bytes_be(bytes))
}

fn find_issuer(subpackets: &[u8]) -> Option<String> {
    let mut pos = 0;
    let mut by_keyid: Option<String> = None;
    let mut by_fp: Option<String> = None;
    while pos < subpackets.len() {
        let l0 = subpackets[pos];
        pos += 1;
        let length = if l0 < 192 {
            l0 as usize
        } else if l0 < 255 {
            let l1 = *subpackets.get(pos)?;
            pos += 1;
            ((l0 as usize - 192) << 8) + l1 as usize + 192
        } else {
            let b = subpackets.get(pos..pos + 4)?;
            pos += 4;
            u32::from_be_bytes([b[0], b[1], b[2], b[3]]) as usize
        };
        if length == 0 {
            continue;
        }
        let body = subpackets.get(pos..pos + length)?;
        pos += length;
        let stype = body[0] & 0x7f;
        let data = &body[1..];
        if stype == 16 && data.len() >= 8 {
            by_keyid = Some(hex_upper(&data[..8]));
        } else if stype == 33 && data.len() >= 9 {
            let fp = &data[1..];
            by_fp = Some(hex_upper(&fp[fp.len() - 8..]));
        }
    }
    by_keyid.or(by_fp)
}

fn read_u8(data: &[u8], pos: &mut usize) -> Result<u8> {
    let b = *data
        .get(*pos)
        .ok_or_else(|| anyhow!("unexpected end of packet"))?;
    *pos += 1;
    Ok(b)
}

fn read_u16(data: &[u8], pos: &mut usize) -> Result<u16> {
    let b = data
        .get(*pos..*pos + 2)
        .ok_or_else(|| anyhow!("unexpected end of packet (u16)"))?;
    *pos += 2;
    Ok(u16::from_be_bytes([b[0], b[1]]))
}

fn read_u32(data: &[u8], pos: &mut usize) -> Result<u32> {
    let b = data
        .get(*pos..*pos + 4)
        .ok_or_else(|| anyhow!("unexpected end of packet (u32)"))?;
    *pos += 4;
    Ok(u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
}

fn read_slice<'a>(data: &'a [u8], pos: &mut usize, n: usize) -> Result<&'a [u8]> {
    let s = data
        .get(*pos..*pos + n)
        .ok_or_else(|| anyhow!("unexpected end of packet (need {n} bytes)"))?;
    *pos += n;
    Ok(s)
}

fn hex_upper(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push_str(&format!("{b:02X}"));
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hash_algo_ids() {
        assert_eq!(PgpHashAlgo::from_id(8), Some(PgpHashAlgo::Sha256));
        assert_eq!(PgpHashAlgo::from_id(10), Some(PgpHashAlgo::Sha512));
        assert_eq!(PgpHashAlgo::from_id(99), None);
        assert_eq!(PgpHashAlgo::Sha256.digest(b"").len(), 32);
        assert_eq!(PgpHashAlgo::Sha512.digest(b"").len(), 64);
    }

    #[test]
    fn find_issuer_reads_type16() {
        let mut sp = vec![9u8, 16];
        sp.extend_from_slice(&[0xDE, 0xAD, 0xBE, 0xEF, 0x01, 0x02, 0x03, 0x04]);
        assert_eq!(find_issuer(&sp), Some("DEADBEEF01020304".to_string()));
    }

    #[test]
    fn find_issuer_derives_from_fingerprint_type33() {
        let mut fp = vec![0x04u8];
        fp.extend_from_slice(&(0u8..20).collect::<Vec<u8>>());
        let mut sp = vec![(fp.len() + 1) as u8, 33];
        sp.extend_from_slice(&fp);
        assert_eq!(find_issuer(&sp), Some("0C0D0E0F10111213".to_string()));
    }
}
