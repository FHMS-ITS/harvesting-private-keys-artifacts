use curve_ops::Curve;
use num_bigint::BigUint;
use sha2::{Digest, Sha256};

use crate::commit::strip_gpgsig;
use crate::framing::{pgp_signed_digest, ssh_signed_digest, x509_signed_digest};
use crate::pgp::{self, PgpParse};
use crate::ssh::{self, SshParse};
use crate::x509::{self, X509Parse};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Scheme {
    Pgp,
    Ssh,
    X509,
}

impl Scheme {
    pub fn as_str(&self) -> &'static str {
        match self {
            Scheme::Pgp => "pgp",
            Scheme::Ssh => "ssh",
            Scheme::X509 => "x509",
        }
    }
}

#[derive(Debug, Clone)]
pub struct ExtractedSig {
    pub artifact: String,
    pub key_id: String,
    pub scheme: Scheme,
    pub r: BigUint,
    pub s: BigUint,
    pub digest: Vec<u8>,
    pub embedded: Option<(Curve, Vec<u8>)>,
    pub issuer: Option<String>,
}

#[derive(Debug, Default, Clone)]
pub struct ExtractStats {
    pub commits: usize,
    pub pgp_ecdsa: usize,
    pub ssh_ecdsa: usize,
    pub x509_ecdsa: usize,
    pub skipped_non_ecdsa: usize,
    pub unknown_scheme: usize,
    pub parse_failed: usize,
    pub tag_mismatch: usize,
}

pub fn extract_commit(
    repo: &str,
    sha: &str,
    raw: &[u8],
    stats: &mut ExtractStats,
) -> Option<ExtractedSig> {
    stats.commits += 1;
    let artifact = format!("{repo}/{sha}");
    let stripped = match strip_gpgsig(raw) {
        Ok(s) => s,
        Err(e) => {
            stats.parse_failed += 1;
            tracing::warn!("git-extractor: {artifact}: {e:#}");
            return None;
        }
    };
    let armor = stripped.sig_armor.as_str();
    let pre = stripped.pre_image.as_slice();

    if armor.contains("BEGIN PGP SIGNATURE") || armor.contains("BEGIN PGP MESSAGE") {
        extract_pgp(&artifact, armor, pre, stats)
    } else if armor.contains("BEGIN SSH SIGNATURE") {
        extract_ssh(&artifact, armor, pre, stats)
    } else if armor.contains("BEGIN SIGNED MESSAGE") {
        extract_x509(&artifact, armor, stats)
    } else {
        stats.unknown_scheme += 1;
        tracing::debug!("git-extractor: {artifact}: unknown signature scheme");
        None
    }
}

fn extract_pgp(
    artifact: &str,
    armor: &str,
    pre: &[u8],
    stats: &mut ExtractStats,
) -> Option<ExtractedSig> {
    let sig = match pgp::parse_signature(armor) {
        Ok(PgpParse::Ecdsa(sig)) => sig,
        Ok(PgpParse::SkipNonEcdsa(_)) | Ok(PgpParse::SkipV3) => {
            stats.skipped_non_ecdsa += 1;
            return None;
        }
        Err(e) => {
            stats.parse_failed += 1;
            tracing::warn!("git-extractor: {artifact}: PGP parse: {e:#}");
            return None;
        }
    };
    let digest = match pgp_signed_digest(&sig, pre) {
        Ok(d) => d,
        Err(e) => {
            stats.tag_mismatch += 1;
            tracing::warn!("git-extractor: {artifact}: {e:#}");
            return None;
        }
    };
    stats.pgp_ecdsa += 1;
    let key_id = format!(
        "pgp:{}",
        sig.issuer.clone().unwrap_or_else(|| "None".to_string())
    );
    Some(ExtractedSig {
        artifact: artifact.to_string(),
        key_id,
        scheme: Scheme::Pgp,
        r: sig.r,
        s: sig.s,
        digest,
        embedded: None,
        issuer: sig.issuer,
    })
}

fn extract_ssh(
    artifact: &str,
    armor: &str,
    pre: &[u8],
    stats: &mut ExtractStats,
) -> Option<ExtractedSig> {
    let sig = match ssh::parse_signature(armor) {
        Ok(SshParse::Ecdsa(sig)) => sig,
        Ok(SshParse::SkipNonEcdsa) => {
            stats.skipped_non_ecdsa += 1;
            return None;
        }
        Err(e) => {
            stats.parse_failed += 1;
            tracing::warn!("git-extractor: {artifact}: SSH parse: {e:#}");
            return None;
        }
    };
    let digest = match ssh_signed_digest(&sig, pre) {
        Ok(d) => d,
        Err(e) => {
            stats.parse_failed += 1;
            tracing::warn!("git-extractor: {artifact}: SSH framing: {e:#}");
            return None;
        }
    };
    stats.ssh_ecdsa += 1;
    let key_id = format!("ssh:{}", hex_lower(&Sha256::digest(&sig.publickey_blob)));
    Some(ExtractedSig {
        artifact: artifact.to_string(),
        key_id,
        scheme: Scheme::Ssh,
        r: sig.r,
        s: sig.s,
        digest,
        embedded: Some((sig.curve, sig.q_uncompressed)),
        issuer: None,
    })
}

fn extract_x509(artifact: &str, armor: &str, stats: &mut ExtractStats) -> Option<ExtractedSig> {
    let sig = match x509::parse_signature(armor) {
        Ok(X509Parse::Ecdsa(sig)) => sig,
        Ok(X509Parse::SkipNonEcdsa) => {
            stats.skipped_non_ecdsa += 1;
            return None;
        }
        Err(e) => {
            stats.parse_failed += 1;
            tracing::warn!("git-extractor: {artifact}: X.509 parse: {e:#}");
            return None;
        }
    };
    let digest = x509_signed_digest(&sig);
    stats.x509_ecdsa += 1;
    let key_id = format!("x509:{}", sig.cert_fingerprint);
    Some(ExtractedSig {
        artifact: artifact.to_string(),
        key_id,
        scheme: Scheme::X509,
        r: sig.r,
        s: sig.s,
        digest,
        embedded: Some((sig.curve, sig.q_uncompressed)),
        issuer: None,
    })
}

fn hex_lower(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push_str(&format!("{b:02x}"));
    }
    s
}
