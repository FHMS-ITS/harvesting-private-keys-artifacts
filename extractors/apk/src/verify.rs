use anyhow::{anyhow, bail, Result};
use const_oid::ObjectIdentifier;
use ecdsa::signature::hazmat::PrehashVerifier;
use spki::SubjectPublicKeyInfoRef;

const OID_EC_PUBLIC_KEY: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.2.1");
const OID_P256: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.3.1.7");
const OID_P384: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.132.0.34");
const OID_P521: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.132.0.35");

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EcCurve {
    P256,
    P384,
    P521,
}

impl EcCurve {
    pub fn proto_value(self) -> i32 {
        match self {
            EcCurve::P256 => 2,
            EcCurve::P384 => 3,
            EcCurve::P521 => 4,
        }
    }
    pub fn qlen_bits(self) -> usize {
        match self {
            EcCurve::P256 => 256,
            EcCurve::P384 => 384,
            EcCurve::P521 => 521,
        }
    }
}

pub enum EcKey {
    P256(p256::ecdsa::VerifyingKey),
    P384(p384::ecdsa::VerifyingKey),
    P521(p521::ecdsa::VerifyingKey),
}

impl EcKey {
    pub fn parse(spki: &[u8]) -> Result<EcKey> {
        let info =
            SubjectPublicKeyInfoRef::try_from(spki).map_err(|e| anyhow!("parse SPKI: {e}"))?;
        if info.algorithm.oid != OID_EC_PUBLIC_KEY {
            bail!(
                "EcKey::parse: not an EC public key (algorithm OID {})",
                info.algorithm.oid
            );
        }
        let curve_oid = info
            .algorithm
            .parameters_oid()
            .map_err(|e| anyhow!("EcKey::parse: read named-curve OID: {e}"))?;
        let point = info
            .subject_public_key
            .as_bytes()
            .ok_or_else(|| anyhow!("EcKey::parse: EC point is not byte-aligned"))?;

        match curve_oid {
            OID_P256 => Ok(EcKey::P256(
                p256::ecdsa::VerifyingKey::from_sec1_bytes(point)
                    .map_err(|e| anyhow!("P-256 point: {e}"))?,
            )),
            OID_P384 => Ok(EcKey::P384(
                p384::ecdsa::VerifyingKey::from_sec1_bytes(point)
                    .map_err(|e| anyhow!("P-384 point: {e}"))?,
            )),
            OID_P521 => Ok(EcKey::P521(
                p521::ecdsa::VerifyingKey::from_sec1_bytes(point)
                    .map_err(|e| anyhow!("P-521 point: {e}"))?,
            )),
            other => bail!("EcKey::parse: unsupported EC curve OID {other}"),
        }
    }

    pub fn curve(&self) -> EcCurve {
        match self {
            EcKey::P256(_) => EcCurve::P256,
            EcKey::P384(_) => EcCurve::P384,
            EcKey::P521(_) => EcCurve::P521,
        }
    }

    pub fn compressed(&self) -> Vec<u8> {
        match self {
            EcKey::P256(k) => k.to_encoded_point(true).as_bytes().to_vec(),
            EcKey::P384(k) => k.to_encoded_point(true).as_bytes().to_vec(),
            EcKey::P521(k) => k.to_encoded_point(true).as_bytes().to_vec(),
        }
    }

    pub fn verify_split(
        &self,
        digest: &[u8],
        der_sig: &[u8],
    ) -> Result<Option<(Vec<u8>, Vec<u8>)>> {
        match self {
            EcKey::P256(k) => {
                let sig = match p256::ecdsa::Signature::from_der(der_sig) {
                    Ok(s) => s,
                    Err(e) => bail!("verify_split: bad DER signature: {e}"),
                };
                if k.verify_prehash(digest, &sig).is_err() {
                    return Ok(None);
                }
                Ok(Some(split_rs(&sig.to_bytes())))
            }
            EcKey::P384(k) => {
                let sig = match p384::ecdsa::Signature::from_der(der_sig) {
                    Ok(s) => s,
                    Err(e) => bail!("verify_split: bad DER signature: {e}"),
                };
                if k.verify_prehash(digest, &sig).is_err() {
                    return Ok(None);
                }
                Ok(Some(split_rs(&sig.to_bytes())))
            }
            EcKey::P521(k) => {
                let sig = match p521::ecdsa::Signature::from_der(der_sig) {
                    Ok(s) => s,
                    Err(e) => bail!("verify_split: bad DER signature: {e}"),
                };
                if k.verify_prehash(digest, &sig).is_err() {
                    return Ok(None);
                }
                Ok(Some(split_rs(&sig.to_bytes())))
            }
        }
    }
}

fn split_rs(rs: &[u8]) -> (Vec<u8>, Vec<u8>) {
    let half = rs.len() / 2;
    (rs[..half].to_vec(), rs[half..].to_vec())
}

#[cfg(test)]
mod tests {
    use super::*;
    use ecdsa::signature::hazmat::PrehashSigner;
    use p256::pkcs8::EncodePublicKey;

    #[test]
    fn p256_roundtrip_verifies_and_rejects() {
        let sk = p256::ecdsa::SigningKey::from_slice(&[0x11u8; 32]).unwrap();
        let vk = p256::ecdsa::VerifyingKey::from(&sk);
        let spki = vk.to_public_key_der().unwrap();

        let key = EcKey::parse(spki.as_bytes()).unwrap();
        assert_eq!(key.curve(), EcCurve::P256);
        assert_eq!(key.compressed().len(), 33);

        let digest = [7u8; 32];
        let sig: p256::ecdsa::Signature = sk.sign_prehash(&digest).unwrap();
        let (r, s) = key
            .verify_split(&digest, sig.to_der().as_bytes())
            .unwrap()
            .expect("should verify");
        assert_eq!(r.len(), 32);
        assert_eq!(s.len(), 32);

        assert!(key
            .verify_split(&[8u8; 32], sig.to_der().as_bytes())
            .unwrap()
            .is_none());
        assert!(key
            .verify_split(&digest, &[0x30, 0x02, 0x01, 0x01])
            .is_err());
    }
}
