use anyhow::{bail, Result};
use curve_ops::Curve;
use sha2::{Digest, Sha256, Sha384, Sha512};

use crate::pgp::PgpSig;
use crate::ssh::{construct_signed_data, SshSig};
use crate::x509::X509Sig;

pub fn pgp_signed_digest(sig: &PgpSig, pre_image: &[u8]) -> Result<Vec<u8>> {
    let mut buf = Vec::with_capacity(pre_image.len() + sig.hash_suffix.len());
    buf.extend_from_slice(pre_image);
    buf.extend_from_slice(&sig.hash_suffix);
    let digest = sig.hash_algo.digest(&buf);
    if digest.len() < 2 || digest[..2] != sig.hash_tag {
        bail!("PGP hash-tag mismatch (recomputed digest does not match the signature)");
    }
    Ok(digest)
}

pub fn ssh_signed_digest(sig: &SshSig, pre_image: &[u8]) -> Result<Vec<u8>> {
    let inner = ssh_inner_hash(&sig.hash_algorithm, pre_image)?;
    let frame = construct_signed_data(&sig.namespace, &sig.reserved, &sig.hash_algorithm, &inner);
    outer_hash_for_curve(sig.curve, &frame)
}

pub fn x509_signed_digest(sig: &X509Sig) -> Vec<u8> {
    sig.hash.digest(&sig.signed_attrs)
}

fn ssh_inner_hash(algo: &[u8], data: &[u8]) -> Result<Vec<u8>> {
    match algo {
        b"sha256" => Ok(Sha256::digest(data).to_vec()),
        b"sha512" => Ok(Sha512::digest(data).to_vec()),
        other => bail!(
            "unsupported SSH hash algorithm {:?}",
            String::from_utf8_lossy(other)
        ),
    }
}

fn outer_hash_for_curve(c: Curve, data: &[u8]) -> Result<Vec<u8>> {
    match c {
        Curve::Secp256r1 => Ok(Sha256::digest(data).to_vec()),
        Curve::Secp384r1 => Ok(Sha384::digest(data).to_vec()),
        Curve::Secp521r1 => Ok(Sha512::digest(data).to_vec()),
        other => bail!("SSH ECDSA over unexpected curve {other:?}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pgp::PgpHashAlgo;

    #[test]
    fn pgp_digest_appends_suffix_and_checks_tag() {
        let pre = b"commit-bytes";
        let suffix = b"\x04\x00\x10suffix".to_vec();
        let mut buf = pre.to_vec();
        buf.extend_from_slice(&suffix);
        let full = Sha256::digest(&buf).to_vec();
        let sig = PgpSig {
            r: 1u32.into(),
            s: 1u32.into(),
            hash_algo: PgpHashAlgo::Sha256,
            hash_suffix: suffix,
            hash_tag: [full[0], full[1]],
            issuer: None,
        };
        assert_eq!(pgp_signed_digest(&sig, pre).unwrap(), full);

        let mut bad = sig.clone();
        bad.hash_tag = [0xAB, 0xCD];
        assert!(pgp_signed_digest(&bad, pre).is_err());
    }

    #[test]
    fn ssh_digest_is_inner_then_curve_outer() {
        let sig = SshSig {
            r: 1u32.into(),
            s: 1u32.into(),
            curve: Curve::Secp256r1,
            q_uncompressed: vec![],
            namespace: b"git".to_vec(),
            reserved: b"".to_vec(),
            hash_algorithm: b"sha512".to_vec(),
            publickey_blob: vec![],
        };
        let pre = b"the commit";
        let inner = Sha512::digest(pre).to_vec();
        let frame = construct_signed_data(b"git", b"", b"sha512", &inner);
        let want = Sha256::digest(&frame).to_vec();
        assert_eq!(ssh_signed_digest(&sig, pre).unwrap(), want);
    }
}
