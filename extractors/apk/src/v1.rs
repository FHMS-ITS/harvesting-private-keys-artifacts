use std::io::{Cursor, Read};

use anyhow::{anyhow, bail, Context, Result};
use cms::cert::CertificateChoices;
use cms::content_info::ContentInfo;
use cms::signed_data::SignedData;
use const_oid::ObjectIdentifier;
use der::{Decode, Encode};
use sha2::{Digest as _, Sha256, Sha384, Sha512};

use crate::extract::{ApkSig, ExtractStats};
use crate::msghash::bits_to_int;
use crate::verify::EcKey;

const OID_SIGNED_DATA: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.7.2");
const OID_EC_PUBLIC_KEY: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.2.1");
const OID_ECDSA_SHA1: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.4.1");
const OID_ECDSA_SHA256: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.4.3.2");
const OID_ECDSA_SHA384: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.4.3.3");
const OID_ECDSA_SHA512: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.4.3.4");
const OID_SHA256: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.2.1");
const OID_SHA384: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.2.2");
const OID_SHA512: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.2.3");

pub fn extract_v1(apk: &[u8], out: &mut Vec<ApkSig>, stats: &mut ExtractStats) -> Result<()> {
    let mut zip = zip::ZipArchive::new(Cursor::new(apk)).context("open APK as ZIP")?;
    let mut ec_names: Vec<String> = Vec::new();
    let mut non_ecdsa_blocks = 0usize;
    for i in 0..zip.len() {
        let Some(name) = zip.name_for_index(i) else {
            continue;
        };
        let up = name.to_ascii_uppercase();
        if !up.starts_with("META-INF/") {
            continue;
        }
        if up.ends_with(".EC") {
            ec_names.push(name.to_string());
        } else if up.ends_with(".RSA") || up.ends_with(".DSA") {
            non_ecdsa_blocks += 1;
        }
    }
    stats.skipped_non_ecdsa += non_ecdsa_blocks;

    for name in ec_names {
        let der_bytes = read_entry(&mut zip, &name)?.ok_or_else(|| anyhow!("{name} vanished"))?;
        let sf_name = format!("{}.SF", &name[..name.len() - 3]);
        let sf_content = read_entry(&mut zip, &sf_name)?;
        extract_one_ec(&der_bytes, sf_content.as_deref(), out, stats)
            .with_context(|| format!("v1 {name}"))?;
    }
    Ok(())
}

fn read_entry(zip: &mut zip::ZipArchive<Cursor<&[u8]>>, name: &str) -> Result<Option<Vec<u8>>> {
    match zip.by_name(name) {
        Ok(mut f) => {
            let mut b = Vec::new();
            f.read_to_end(&mut b)
                .with_context(|| format!("read {name}"))?;
            Ok(Some(b))
        }
        Err(zip::result::ZipError::FileNotFound) => Ok(None),
        Err(e) => Err(anyhow!("open {name}: {e}")),
    }
}

fn extract_one_ec(
    der_bytes: &[u8],
    sf_content: Option<&[u8]>,
    out: &mut Vec<ApkSig>,
    stats: &mut ExtractStats,
) -> Result<()> {
    let ci = ContentInfo::from_der(der_bytes).context("parse PKCS#7 ContentInfo")?;
    if ci.content_type != OID_SIGNED_DATA {
        bail!("not a PKCS#7 SignedData (content type {})", ci.content_type);
    }
    let sd: SignedData = ci.content.decode_as().context("decode SignedData")?;

    let signer = sd
        .signer_infos
        .0
        .as_slice()
        .first()
        .ok_or_else(|| anyhow!("no SignerInfo"))?;

    let sa = signer.signature_algorithm.oid;
    let is_ecdsa = sa == OID_EC_PUBLIC_KEY
        || sa == OID_ECDSA_SHA1
        || sa == OID_ECDSA_SHA256
        || sa == OID_ECDSA_SHA384
        || sa == OID_ECDSA_SHA512;
    if !is_ecdsa {
        stats.skipped_non_ecdsa += 1;
        return Ok(());
    }
    stats.ecdsa_sigs += 1;

    let pre_image: Vec<u8> = match signer.signed_attrs.as_ref() {
        Some(sa) => sa.to_der().context("encode signedAttrs SET OF")?,
        None => sf_content
            .ok_or_else(|| anyhow!("signer has no signedAttrs and the .SF content is missing"))?
            .to_vec(),
    };

    let dg = signer.digest_alg.oid;
    let digest = if dg == OID_SHA256 {
        Sha256::digest(&pre_image).to_vec()
    } else if dg == OID_SHA384 {
        Sha384::digest(&pre_image).to_vec()
    } else if dg == OID_SHA512 {
        Sha512::digest(&pre_image).to_vec()
    } else {
        stats.dropped += 1;
        tracing::warn!("apk-extractor: v1 dropped: unsupported digest algorithm {dg}");
        return Ok(());
    };

    let spki_der = first_cert_spki(&sd)?;
    let key = match EcKey::parse(&spki_der) {
        Ok(k) => k,
        Err(e) => {
            stats.dropped += 1;
            tracing::warn!("apk-extractor: v1 dropped: {e}");
            return Ok(());
        }
    };

    match key.verify_split(&digest, signer.signature.as_bytes()) {
        Ok(Some((r, s))) => {
            stats.verified += 1;
            out.push(ApkSig {
                compressed_pubkey: key.compressed(),
                curve: key.curve(),
                msg_hash: bits_to_int(&digest, key.curve().qlen_bits()),
                r,
                s,
                alg_id: 0,
                scheme: "v1",
            });
        }
        Ok(None) => {
            stats.dropped += 1;
            tracing::warn!("apk-extractor: v1 dropped: signature does not verify");
        }
        Err(e) => {
            stats.dropped += 1;
            tracing::warn!("apk-extractor: v1 dropped: {e}");
        }
    }
    Ok(())
}

fn first_cert_spki(sd: &SignedData) -> Result<Vec<u8>> {
    let certs = sd
        .certificates
        .as_ref()
        .ok_or_else(|| anyhow!("no certificates in SignedData"))?;
    for choice in certs.0.iter() {
        if let CertificateChoices::Certificate(cert) = choice {
            return cert
                .tbs_certificate
                .subject_public_key_info
                .to_der()
                .context("encode certificate SPKI");
        }
    }
    Err(anyhow!("no X.509 certificate in SignedData"))
}
