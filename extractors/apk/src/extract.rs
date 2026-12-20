use crate::algid::{ecdsa_hash_for_alg, EcdsaHash};
use crate::block::{find_signing_block_pairs, iter_id_value_pairs, ID_V2, ID_V3, ID_V31};
use crate::msghash::bits_to_int;
use crate::signers::{parse_signers, Scheme};
use crate::verify::{EcCurve, EcKey};
use anyhow::Result;
use sha2::{Digest as _, Sha256, Sha512};

#[derive(Debug, Clone)]
pub struct ApkSig {
    pub compressed_pubkey: Vec<u8>,
    pub curve: EcCurve,
    pub msg_hash: Vec<u8>,
    pub r: Vec<u8>,
    pub s: Vec<u8>,
    pub alg_id: u32,
    pub scheme: &'static str,
}

#[derive(Debug, Default, Clone)]
pub struct ExtractStats {
    pub signers: usize,
    pub ecdsa_sigs: usize,
    pub verified: usize,
    pub skipped_non_ecdsa: usize,
    pub dropped: usize,
}

pub fn extract_apk(apk: &[u8]) -> Result<(Vec<ApkSig>, ExtractStats)> {
    let mut out = Vec::new();
    let mut stats = ExtractStats::default();

    crate::v1::extract_v1(apk, &mut out, &mut stats)?;

    if let Some(pairs_region) = find_signing_block_pairs(apk)? {
        for pair in iter_id_value_pairs(pairs_region)? {
            let (scheme, label) = match pair.id {
                ID_V2 => (Scheme::V2, "v2"),
                ID_V3 | ID_V31 => (Scheme::V3, "v3"),
                _ => continue,
            };
            for signer in parse_signers(pair.value, scheme)? {
                stats.signers += 1;
                extract_signer(&signer, label, &mut out, &mut stats);
            }
        }
    }
    Ok((out, stats))
}

fn extract_signer(
    signer: &crate::signers::ParsedSigner,
    scheme: &'static str,
    out: &mut Vec<ApkSig>,
    stats: &mut ExtractStats,
) {
    let mut key: Option<EcKey> = None;
    for &(alg, der_sig) in &signer.signatures {
        let hash = match ecdsa_hash_for_alg(alg) {
            Some(h) => h,
            None => {
                stats.skipped_non_ecdsa += 1;
                continue;
            }
        };
        stats.ecdsa_sigs += 1;

        if key.is_none() {
            match EcKey::parse(signer.spki) {
                Ok(k) => key = Some(k),
                Err(e) => {
                    stats.dropped += 1;
                    tracing::warn!("apk-extractor: dropped ECDSA sig: {e}");
                    continue;
                }
            }
        }
        let key = key.as_ref().expect("key parsed above");

        let digest = hash_preimage(hash, signer.signed_data);
        match key.verify_split(&digest, der_sig) {
            Ok(Some((r, s))) => {
                stats.verified += 1;
                out.push(ApkSig {
                    compressed_pubkey: key.compressed(),
                    curve: key.curve(),
                    msg_hash: bits_to_int(&digest, key.curve().qlen_bits()),
                    r,
                    s,
                    alg_id: alg,
                    scheme,
                });
            }
            Ok(None) => {
                stats.dropped += 1;
                tracing::warn!(
                    "apk-extractor: dropped ECDSA sig (alg 0x{alg:04x}): does not verify"
                );
            }
            Err(e) => {
                stats.dropped += 1;
                tracing::warn!("apk-extractor: dropped ECDSA sig (alg 0x{alg:04x}): {e}");
            }
        }
    }
}

fn hash_preimage(hash: EcdsaHash, data: &[u8]) -> Vec<u8> {
    match hash {
        EcdsaHash::Sha256 => Sha256::digest(data).to_vec(),
        EcdsaHash::Sha512 => Sha512::digest(data).to_vec(),
    }
}
