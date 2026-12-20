use std::collections::BTreeMap;

use curve_ops::{AffinePoint, Curve};
use num_bigint::BigUint;

use crate::curve::{affine_from_uncompressed, qlen_bits, recovery_band};
use crate::extract::{ExtractedSig, Scheme};
use crate::keyserver::{lookup_ecdsa_key, Keyserver};
use crate::msghash::{bits_to_int, bits_to_int_value};

const MAX_RECOVERY_SIGS: usize = 50;

#[derive(Debug, Clone)]
pub struct RecoveredSig {
    pub artifact: String,
    pub scheme: Scheme,
    pub msg_hash: Vec<u8>,
    pub r: Vec<u8>,
    pub s: Vec<u8>,
}

#[derive(Debug, Clone)]
pub struct RecoveredGroup {
    pub key_id: String,
    pub curve: Curve,
    pub compressed_pubkey: Vec<u8>,
    pub sigs: Vec<RecoveredSig>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeySource {
    Embedded,
    Keyserver,
    Recovered,
}

impl KeySource {
    pub fn as_str(&self) -> &'static str {
        match self {
            KeySource::Embedded => "embedded",
            KeySource::Keyserver => "keyserver",
            KeySource::Recovered => "recovered",
        }
    }
}

#[derive(Debug, Default, Clone)]
pub struct RecoverStats {
    pub groups: usize,
    pub resolved_embedded: usize,
    pub resolved_keyserver: usize,
    pub resolved_recovered: usize,
    pub dropped_unresolved: usize,
    pub dropped_bad_key: usize,
    pub sigs_emitted: usize,
    pub sigs_dropped: usize,
}

pub fn recover_groups(
    sigs: Vec<ExtractedSig>,
    ks: &dyn Keyserver,
    use_keyserver: bool,
    stats: &mut RecoverStats,
) -> Vec<RecoveredGroup> {
    let mut out = Vec::new();
    for (key_id, group) in group_by_key_id(sigs) {
        stats.groups += 1;
        let resolved = resolve_key(&key_id, &group, ks, use_keyserver);
        let (curve, q, source) = match resolved {
            Some(v) => v,
            None => {
                stats.dropped_unresolved += 1;
                tracing::warn!(
                    "git-extractor: group {key_id}: could not resolve a public key; dropped"
                );
                continue;
            }
        };
        let mut verified = Vec::new();
        for sig in &group {
            let msg_hash = bits_to_int(&sig.digest, qlen_bits(curve));
            let h = BigUint::from_bytes_be(&msg_hash);
            if curve.verify_ecdsa(&q, &h, &sig.r, &sig.s) {
                verified.push(RecoveredSig {
                    artifact: sig.artifact.clone(),
                    scheme: sig.scheme,
                    msg_hash,
                    r: curve.encode_field_be(&sig.r),
                    s: curve.encode_field_be(&sig.s),
                });
            } else {
                stats.sigs_dropped += 1;
                tracing::warn!(
                    "git-extractor: group {key_id}: signature {} does not verify against the {} key; dropped",
                    sig.artifact,
                    source.as_str()
                );
            }
        }
        if verified.is_empty() {
            stats.dropped_bad_key += 1;
            tracing::warn!(
                "git-extractor: group {key_id}: {} key verified none of {} signature(s); group dropped",
                source.as_str(),
                group.len()
            );
            continue;
        }
        match source {
            KeySource::Embedded => stats.resolved_embedded += 1,
            KeySource::Keyserver => stats.resolved_keyserver += 1,
            KeySource::Recovered => stats.resolved_recovered += 1,
        }
        stats.sigs_emitted += verified.len();
        out.push(RecoveredGroup {
            key_id,
            curve,
            compressed_pubkey: curve.sec1_compress(&q),
            sigs: verified,
        });
    }
    out
}

fn group_by_key_id(sigs: Vec<ExtractedSig>) -> Vec<(String, Vec<ExtractedSig>)> {
    let mut order: Vec<String> = Vec::new();
    let mut map: BTreeMap<String, Vec<ExtractedSig>> = BTreeMap::new();
    for sig in sigs {
        if !map.contains_key(&sig.key_id) {
            order.push(sig.key_id.clone());
        }
        map.entry(sig.key_id.clone()).or_default().push(sig);
    }
    order
        .into_iter()
        .map(|k| {
            let v = map.remove(&k).expect("key inserted above");
            (k, v)
        })
        .collect()
}

fn resolve_key(
    key_id: &str,
    group: &[ExtractedSig],
    ks: &dyn Keyserver,
    use_keyserver: bool,
) -> Option<(Curve, AffinePoint, KeySource)> {
    let first = group.first()?;

    if let Some((curve, ref uncompressed)) = first.embedded {
        match affine_from_uncompressed(curve, uncompressed) {
            Ok(q) => return Some((curve, q, KeySource::Embedded)),
            Err(e) => {
                tracing::warn!("git-extractor: group {key_id}: embedded key invalid: {e:#}");
                return None;
            }
        }
    }

    if use_keyserver {
        if let Some(issuer) = &first.issuer {
            match lookup_ecdsa_key(ks, issuer) {
                Ok(Some((curve, uncompressed))) => {
                    match affine_from_uncompressed(curve, &uncompressed) {
                        Ok(q) => return Some((curve, q, KeySource::Keyserver)),
                        Err(e) => tracing::warn!(
                            "git-extractor: group {key_id}: keyserver key invalid: {e:#}"
                        ),
                    }
                }
                Ok(None) => {}
                Err(e) => tracing::warn!("git-extractor: group {key_id}: keyserver lookup: {e:#}"),
            }
        }
    }

    recover_pgp_key(group).map(|(c, q)| (c, q, KeySource::Recovered))
}

fn recover_pgp_key(group: &[ExtractedSig]) -> Option<(Curve, AffinePoint)> {
    let r_bits = group.first()?.r.bits();
    for &curve in recovery_band(r_bits) {
        let qbits = qlen_bits(curve);
        let mut common: Option<Vec<AffinePoint>> = None;
        for sig in group.iter().take(MAX_RECOVERY_SIGS) {
            let h = bits_to_int_value(&sig.digest, qbits);
            let cands = curve.recover_pubkey_candidates(&h, &sig.r, &sig.s);
            if cands.is_empty() {
                common = None;
                break;
            }
            common = Some(match common {
                None => cands,
                Some(prev) => prev.into_iter().filter(|c| cands.contains(c)).collect(),
            });
            if common.as_ref().is_some_and(|c| c.is_empty()) {
                break;
            }
        }
        if let Some(cands) = common {
            if let Some(q) = cands.into_iter().next() {
                return Some((curve, q));
            }
        }
    }
    None
}
