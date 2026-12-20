use anyhow::{anyhow, bail, Result};
use curve_ops::Curve;
use num_bigint::BigUint;

use crate::armor::decode_block;
use crate::curve::ssh_curve;

#[derive(Debug, Clone)]
pub struct SshSig {
    pub r: BigUint,
    pub s: BigUint,
    pub curve: Curve,
    pub q_uncompressed: Vec<u8>,
    pub namespace: Vec<u8>,
    pub reserved: Vec<u8>,
    pub hash_algorithm: Vec<u8>,
    pub publickey_blob: Vec<u8>,
}

pub enum SshParse {
    Ecdsa(SshSig),
    SkipNonEcdsa,
}

pub fn parse_signature(armor: &str) -> Result<SshParse> {
    let blob = decode_block(armor, "SSH SIGNATURE")?;
    parse_blob(&blob)
}

fn parse_blob(blob: &[u8]) -> Result<SshParse> {
    let mut pos = 0;
    let magic = read_n(blob, &mut pos, 6)?;
    if magic != b"SSHSIG" {
        bail!("bad SSHSIG magic {magic:?}");
    }
    let version = read_u32(blob, &mut pos)?;
    if version != 1 {
        bail!("unsupported SSHSIG version {version}");
    }
    let publickey = read_string(blob, &mut pos)?;
    let namespace = read_string(blob, &mut pos)?;
    let reserved = read_string(blob, &mut pos)?;
    let hash_algorithm = read_string(blob, &mut pos)?;
    let signature = read_string(blob, &mut pos)?;

    let Some((curve, q_uncompressed)) = parse_ecdsa_publickey(publickey)? else {
        return Ok(SshParse::SkipNonEcdsa);
    };
    let (r, s) = parse_ecdsa_signature(signature)?;

    Ok(SshParse::Ecdsa(SshSig {
        r,
        s,
        curve,
        q_uncompressed,
        namespace: namespace.to_vec(),
        reserved: reserved.to_vec(),
        hash_algorithm: hash_algorithm.to_vec(),
        publickey_blob: publickey.to_vec(),
    }))
}

fn parse_ecdsa_publickey(pk: &[u8]) -> Result<Option<(Curve, Vec<u8>)>> {
    let mut pos = 0;
    let key_type = read_string(pk, &mut pos)?;
    let key_type = std::str::from_utf8(key_type).map_err(|e| anyhow!("ssh key type: {e}"))?;
    if !key_type.starts_with("ecdsa-sha2-") {
        return Ok(None);
    }
    let curve_id = read_string(pk, &mut pos)?;
    let curve_id = std::str::from_utf8(curve_id).map_err(|e| anyhow!("ssh curve id: {e}"))?;
    let curve =
        ssh_curve(curve_id).ok_or_else(|| anyhow!("unsupported SSH ECDSA curve {curve_id}"))?;
    let q = read_string(pk, &mut pos)?;
    if q.first() != Some(&0x04) {
        bail!("SSH ECDSA point is not uncompressed");
    }
    Ok(Some((curve, q.to_vec())))
}

fn parse_ecdsa_signature(sig: &[u8]) -> Result<(BigUint, BigUint)> {
    let mut pos = 0;
    let sig_type = read_string(sig, &mut pos)?;
    let sig_type = std::str::from_utf8(sig_type).map_err(|e| anyhow!("ssh sig type: {e}"))?;
    if !sig_type.starts_with("ecdsa-sha2-") {
        bail!("SSH signature type is not ECDSA: {sig_type}");
    }
    let inner = read_string(sig, &mut pos)?;
    let mut ip = 0;
    let r = read_mpint(inner, &mut ip)?;
    let s = read_mpint(inner, &mut ip)?;
    Ok((r, s))
}

pub fn construct_signed_data(
    namespace: &[u8],
    reserved: &[u8],
    hash_algorithm: &[u8],
    message_hash: &[u8],
) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(b"SSHSIG");
    for field in [namespace, reserved, hash_algorithm, message_hash] {
        out.extend_from_slice(&(field.len() as u32).to_be_bytes());
        out.extend_from_slice(field);
    }
    out
}

fn read_u32(data: &[u8], pos: &mut usize) -> Result<u32> {
    let b = data
        .get(*pos..*pos + 4)
        .ok_or_else(|| anyhow!("ssh: short read (u32)"))?;
    *pos += 4;
    Ok(u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
}

fn read_n<'a>(data: &'a [u8], pos: &mut usize, n: usize) -> Result<&'a [u8]> {
    let s = data
        .get(*pos..*pos + n)
        .ok_or_else(|| anyhow!("ssh: short read ({n} bytes)"))?;
    *pos += n;
    Ok(s)
}

fn read_string<'a>(data: &'a [u8], pos: &mut usize) -> Result<&'a [u8]> {
    let len = read_u32(data, pos)? as usize;
    read_n(data, pos, len)
}

fn read_mpint(data: &[u8], pos: &mut usize) -> Result<BigUint> {
    let bytes = read_string(data, pos)?;
    Ok(BigUint::from_bytes_be(bytes))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ssh_string(s: &[u8]) -> Vec<u8> {
        let mut v = (s.len() as u32).to_be_bytes().to_vec();
        v.extend_from_slice(s);
        v
    }

    #[test]
    fn signed_data_layout_matches_protocol() {
        let got = construct_signed_data(b"git", b"", b"sha512", b"ABCD");
        let mut want = b"SSHSIG".to_vec();
        want.extend_from_slice(&ssh_string(b"git"));
        want.extend_from_slice(&ssh_string(b""));
        want.extend_from_slice(&ssh_string(b"sha512"));
        want.extend_from_slice(&ssh_string(b"ABCD"));
        assert_eq!(got, want);
    }

    #[test]
    fn rejects_non_ecdsa_key() {
        let mut blob = b"SSHSIG".to_vec();
        blob.extend_from_slice(&1u32.to_be_bytes());
        let mut pk = ssh_string(b"ssh-ed25519");
        pk.extend_from_slice(&ssh_string(&[0u8; 32]));
        blob.extend_from_slice(&ssh_string(&pk));
        blob.extend_from_slice(&ssh_string(b"git"));
        blob.extend_from_slice(&ssh_string(b""));
        blob.extend_from_slice(&ssh_string(b"sha512"));
        blob.extend_from_slice(&ssh_string(&ssh_string(b"ssh-ed25519")));
        match parse_blob(&blob).unwrap() {
            SshParse::SkipNonEcdsa => {}
            _ => panic!("expected SkipNonEcdsa"),
        }
    }
}
