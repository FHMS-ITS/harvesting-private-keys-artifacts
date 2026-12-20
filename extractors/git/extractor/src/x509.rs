use anyhow::{anyhow, bail, Context, Result};
use cms::cert::CertificateChoices;
use cms::content_info::ContentInfo;
use cms::signed_data::SignedData;
use const_oid::ObjectIdentifier;
use curve_ops::Curve;
use der::{Decode, Encode};
use num_bigint::BigUint;
use sha2::{Digest, Sha256};
use spki::SubjectPublicKeyInfoRef;

use crate::armor::decode_block;
use crate::curve::curve_from_named_oid;

const OID_SIGNED_DATA: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.7.2");
const OID_EC_PUBLIC_KEY: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.2.1");
const OID_ECDSA_SHA1: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.4.1");
const OID_ECDSA_SHA256: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.4.3.2");
const OID_ECDSA_SHA384: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.4.3.3");
const OID_ECDSA_SHA512: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.4.3.4");
const OID_SHA256: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.2.1");
const OID_SHA384: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.2.2");
const OID_SHA512: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.2.3");

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum X509Hash {
    Sha256,
    Sha384,
    Sha512,
}

impl X509Hash {
    fn from_oid(oid: ObjectIdentifier) -> Option<Self> {
        match oid {
            OID_SHA256 => Some(Self::Sha256),
            OID_SHA384 => Some(Self::Sha384),
            OID_SHA512 => Some(Self::Sha512),
            _ => None,
        }
    }

    pub fn digest(&self, data: &[u8]) -> Vec<u8> {
        match self {
            Self::Sha256 => sha2::Sha256::digest(data).to_vec(),
            Self::Sha384 => sha2::Sha384::digest(data).to_vec(),
            Self::Sha512 => sha2::Sha512::digest(data).to_vec(),
        }
    }
}

#[derive(Debug, Clone)]
pub struct X509Sig {
    pub r: BigUint,
    pub s: BigUint,
    pub curve: Curve,
    pub q_uncompressed: Vec<u8>,
    pub signed_attrs: Vec<u8>,
    pub hash: X509Hash,
    pub cert_fingerprint: String,
}

pub enum X509Parse {
    Ecdsa(X509Sig),
    SkipNonEcdsa,
}

pub fn parse_signature(armor: &str) -> Result<X509Parse> {
    let der = decode_block(armor, "SIGNED MESSAGE")?;
    parse_cms(&der)
}

fn parse_cms(der: &[u8]) -> Result<X509Parse> {
    let ci = ContentInfo::from_der(der).context("parse CMS ContentInfo")?;
    if ci.content_type != OID_SIGNED_DATA {
        bail!("not a CMS SignedData (content type {})", ci.content_type);
    }
    let sd: SignedData = ci.content.decode_as().context("decode SignedData")?;

    let signer = sd
        .signer_infos
        .0
        .as_slice()
        .first()
        .ok_or_else(|| anyhow!("CMS has no SignerInfo"))?;

    let sa = signer.signature_algorithm.oid;
    let is_ecdsa = sa == OID_EC_PUBLIC_KEY
        || sa == OID_ECDSA_SHA1
        || sa == OID_ECDSA_SHA256
        || sa == OID_ECDSA_SHA384
        || sa == OID_ECDSA_SHA512;
    if !is_ecdsa {
        return Ok(X509Parse::SkipNonEcdsa);
    }

    let signed_attrs = signer
        .signed_attrs
        .as_ref()
        .ok_or_else(|| anyhow!("CMS SignerInfo has no signedAttrs"))?
        .to_der()
        .context("encode signedAttrs SET OF")?;

    let hash = X509Hash::from_oid(signer.digest_alg.oid)
        .ok_or_else(|| anyhow!("unsupported CMS digest algorithm {}", signer.digest_alg.oid))?;

    let (r, s) = parse_der_ecdsa_sig(signer.signature.as_bytes())?;

    let (curve, q_uncompressed) = first_cert_key(&sd)?;
    let cert_fingerprint = first_cert_fingerprint(&sd)?;

    Ok(X509Parse::Ecdsa(X509Sig {
        r,
        s,
        curve,
        q_uncompressed,
        signed_attrs,
        hash,
        cert_fingerprint,
    }))
}

fn first_cert_key(sd: &SignedData) -> Result<(Curve, Vec<u8>)> {
    let spki_der = first_cert_spki(sd)?;
    let info = SubjectPublicKeyInfoRef::try_from(spki_der.as_slice())
        .map_err(|e| anyhow!("parse cert SPKI: {e}"))?;
    if info.algorithm.oid != OID_EC_PUBLIC_KEY {
        bail!(
            "signer cert is not an EC key (alg OID {})",
            info.algorithm.oid
        );
    }
    let curve_oid = info
        .algorithm
        .parameters_oid()
        .map_err(|e| anyhow!("read named-curve OID: {e}"))?;
    let curve = curve_from_named_oid(curve_oid)
        .ok_or_else(|| anyhow!("unsupported EC curve OID {curve_oid}"))?;
    let point = info
        .subject_public_key
        .as_bytes()
        .ok_or_else(|| anyhow!("EC point is not byte-aligned"))?;
    Ok((curve, point.to_vec()))
}

fn first_cert_spki(sd: &SignedData) -> Result<Vec<u8>> {
    let certs = sd
        .certificates
        .as_ref()
        .ok_or_else(|| anyhow!("CMS has no certificates"))?;
    for choice in certs.0.iter() {
        if let CertificateChoices::Certificate(cert) = choice {
            return cert
                .tbs_certificate
                .subject_public_key_info
                .to_der()
                .context("encode certificate SPKI");
        }
    }
    Err(anyhow!("CMS has no X.509 certificate"))
}

fn first_cert_fingerprint(sd: &SignedData) -> Result<String> {
    let certs = sd
        .certificates
        .as_ref()
        .ok_or_else(|| anyhow!("CMS has no certificates"))?;
    for choice in certs.0.iter() {
        if let CertificateChoices::Certificate(cert) = choice {
            let der = cert.to_der().context("encode certificate")?;
            return Ok(hex_lower(&Sha256::digest(&der)));
        }
    }
    Err(anyhow!("CMS has no X.509 certificate"))
}

fn parse_der_ecdsa_sig(der: &[u8]) -> Result<(BigUint, BigUint)> {
    let (tag, seq, _) = read_tlv(der, 0)?;
    if tag != 0x30 {
        bail!("ECDSA signature is not a SEQUENCE (tag 0x{tag:02x})");
    }
    let (t1, r, p1) = read_tlv(seq, 0)?;
    let (t2, s, _) = read_tlv(seq, p1)?;
    if t1 != 0x02 || t2 != 0x02 {
        bail!("ECDSA signature components are not INTEGERs");
    }
    Ok((BigUint::from_bytes_be(r), BigUint::from_bytes_be(s)))
}

fn read_tlv(data: &[u8], start: usize) -> Result<(u8, &[u8], usize)> {
    let tag = *data
        .get(start)
        .ok_or_else(|| anyhow!("DER: truncated tag"))?;
    let len_byte = *data
        .get(start + 1)
        .ok_or_else(|| anyhow!("DER: truncated length"))?;
    let (len, hdr) = if len_byte < 0x80 {
        (len_byte as usize, 2)
    } else {
        let n = (len_byte & 0x7f) as usize;
        if n == 0 || n > 4 {
            bail!("DER: unsupported length form 0x{len_byte:02x}");
        }
        let mut len = 0usize;
        for i in 0..n {
            let b = *data
                .get(start + 2 + i)
                .ok_or_else(|| anyhow!("DER: truncated long length"))?;
            len = (len << 8) | b as usize;
        }
        (len, 2 + n)
    };
    let content = data
        .get(start + hdr..start + hdr + len)
        .ok_or_else(|| anyhow!("DER: content truncated"))?;
    Ok((tag, content, start + hdr + len))
}

fn hex_lower(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push_str(&format!("{b:02x}"));
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_der_ecdsa_sig() {
        let der = [0x30, 0x07, 0x02, 0x01, 0x01, 0x02, 0x02, 0x00, 0xFF];
        let (r, s) = parse_der_ecdsa_sig(&der).unwrap();
        assert_eq!(r, BigUint::from(1u32));
        assert_eq!(s, BigUint::from(255u32));
    }

    #[test]
    fn rejects_non_sequence_sig() {
        assert!(parse_der_ecdsa_sig(&[0x02, 0x01, 0x01]).is_err());
    }

    #[test]
    fn x509_hash_from_oid() {
        assert_eq!(X509Hash::from_oid(OID_SHA384), Some(X509Hash::Sha384));
        assert_eq!(X509Hash::Sha256.digest(b"").len(), 32);
    }
}
