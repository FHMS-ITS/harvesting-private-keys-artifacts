use std::collections::HashMap;

use biased_nonces_schemas::biased_nonces::v1::Bundle;
use pallas::ledger::primitives::byron;
use pallas::ledger::traverse::MultiEraBlock;

use crate::byron::{signed_message, ByronWitnessKind};
use crate::kes;
use crate::metrics::Metrics;
use extractor_common::bundle::{group_into_bundles, ExtractedSig};
use extractor_common::eddsa;
use extractor_common::keycount::PerKeyCounter;

pub const KIND_TX_VKEY: &str = "tx_vkey";
pub const KIND_TX_BOOTSTRAP: &str = "tx_bootstrap";
pub const KIND_BYRON_TX: &str = "byron_tx";
pub const KIND_OPCERT: &str = "opcert";
pub const KIND_KES_LEAF: &str = "kes_leaf";
pub const KIND_BYRON_BLOCK: &str = "byron_block";
pub const KIND_BYRON_DLGCERT: &str = "byron_dlgcert";

#[derive(Debug, thiserror::Error)]
pub enum ExtractError {
    #[error("slot {slot}: decode block: {msg}")]
    Decode { slot: u64, msg: String },
    #[error("slot {slot}: {kind} field {what}: expected {want} bytes, got {got}")]
    BadFieldLength {
        slot: u64,
        kind: &'static str,
        what: &'static str,
        got: usize,
        want: usize,
    },
    #[error(
        "slot {slot}: {kind} signature ({provenance}) does not verify against its reconstructed \
         message — a decode or message-construction bug, not untrusted data: a synced node already \
         verified every signature in this block"
    )]
    VerifyMismatch {
        slot: u64,
        kind: &'static str,
        provenance: String,
    },
    #[error("slot {slot}: slice header_body from header CBOR: {source}")]
    HeaderBody {
        slot: u64,
        source: crate::cbor::CborError,
    },
    #[error("slot {slot}: reconstruct Byron ToSign from header CBOR: {source}")]
    ByronToSign {
        slot: u64,
        source: crate::cbor::CborError,
    },
    #[error(
        "slot {slot}: Byron block signature is the non-mainnet `{variant}` variant — we have no \
         test vector for its construction and refuse to guess (mainnet is heavyweight-delegation)"
    )]
    UnexpectedByronBlockSig { slot: u64, variant: &'static str },
    #[error(
        "slot {slot}: KES in-tree period underflow — block absolute period {block_period} is below \
         the opcert start period {opcert_start}"
    )]
    KesPeriodUnderflow {
        slot: u64,
        block_period: u64,
        opcert_start: u64,
    },
    #[error(
        "slot {slot}: KES leaf descent failed — body_signature is not a {expected}-byte Sum6Kes \
         blob (got {got}) or in-tree period {period} is out of range"
    )]
    KesDescent {
        slot: u64,
        got: usize,
        expected: usize,
        period: u64,
    },
}

fn metadata(kind: &'static str, slot: u64, provenance: &str) -> HashMap<String, String> {
    HashMap::from([
        ("k".to_string(), kind.to_string()),
        ("s".to_string(), slot.to_string()),
        ("tx".to_string(), provenance.to_string()),
    ])
}

fn verified_sig(
    a_enc: [u8; 32],
    r_enc: [u8; 32],
    s_native: [u8; 32],
    m: &[u8],
    metadata: HashMap<String, String>,
) -> Option<ExtractedSig> {
    if !eddsa::verify(&r_enc, &a_enc, &s_native, m) {
        return None;
    }
    let e = eddsa::challenge(&r_enc, &a_enc, m);
    let s_scalar = eddsa::scalar_from_canonical_bytes(s_native)
        .expect("verify() above already accepted s as a canonical scalar");
    let mut metadata = metadata;
    metadata.insert("m".to_string(), hex::encode(m));
    Some(ExtractedSig {
        pubkey: a_enc,
        r_enc,
        s_be: eddsa::scalar_to_be_bytes(&s_scalar),
        challenge_be: eddsa::scalar_to_be_bytes(&e),
        nonce_hash_be: eddsa::scalar_to_be_bytes(&eddsa::dropped_prefix_nonce(m)),
        metadata,
    })
}

fn fixed<const N: usize>(
    bytes: &[u8],
    slot: u64,
    kind: &'static str,
    what: &'static str,
) -> Result<[u8; N], ExtractError> {
    <[u8; N]>::try_from(bytes).map_err(|_| ExtractError::BadFieldLength {
        slot,
        kind,
        what,
        got: bytes.len(),
        want: N,
    })
}

#[allow(clippy::too_many_arguments)]
fn push_sig(
    sigs: &mut Vec<ExtractedSig>,
    metrics: &Metrics,
    kind: &'static str,
    slot: u64,
    a_enc: [u8; 32],
    sig64: [u8; 64],
    m: &[u8],
    provenance: &str,
) -> Result<(), ExtractError> {
    let r_enc: [u8; 32] = sig64[..32].try_into().expect("32 of a 64-byte signature");
    let s: [u8; 32] = sig64[32..].try_into().expect("32 of a 64-byte signature");
    match verified_sig(a_enc, r_enc, s, m, metadata(kind, slot, provenance)) {
        Some(es) => {
            sigs.push(es);
            metrics
                .sigs_extracted_total
                .with_label_values(&[kind])
                .inc();
            Ok(())
        }
        None => Err(ExtractError::VerifyMismatch {
            slot,
            kind,
            provenance: provenance.to_string(),
        }),
    }
}

#[allow(clippy::too_many_arguments)]
pub fn extract_block(
    source: &str,
    point_slot: u64,
    block_hash: &[u8],
    block_bytes: &[u8],
    protocol_magic: u64,
    metrics: &Metrics,
    max_sigs_per_key: Option<u64>,
    key_counter: &mut PerKeyCounter,
) -> Result<Vec<Bundle>, ExtractError> {
    let block = MultiEraBlock::decode(block_bytes).map_err(|e| ExtractError::Decode {
        slot: point_slot,
        msg: e.to_string(),
    })?;
    let slot = block.slot();
    metrics.blocks_decoded_total.inc();
    let block_hash_hex = hex::encode(block_hash);

    let mut sigs: Vec<ExtractedSig> = Vec::new();

    extract_header_sigs(
        &block,
        slot,
        &block_hash_hex,
        protocol_magic,
        metrics,
        &mut sigs,
    )?;

    for tx in block.txs() {
        let tx_hash = *tx.hash();
        if let Some(byron_tx) = tx.as_byron() {
            extract_byron_tx(byron_tx, tx_hash, protocol_magic, slot, metrics, &mut sigs)?;
        } else {
            let m = tx_hash;
            let txid_hex = hex::encode(tx_hash);
            for w in tx.vkey_witnesses() {
                let a_enc = fixed::<32>(w.vkey.as_slice(), slot, KIND_TX_VKEY, "vkey")?;
                let sig = fixed::<64>(w.signature.as_slice(), slot, KIND_TX_VKEY, "signature")?;
                push_sig(
                    &mut sigs,
                    metrics,
                    KIND_TX_VKEY,
                    slot,
                    a_enc,
                    sig,
                    &m,
                    &txid_hex,
                )?;
            }
            for w in tx.bootstrap_witnesses() {
                let a_enc = fixed::<32>(
                    w.public_key.as_slice(),
                    slot,
                    KIND_TX_BOOTSTRAP,
                    "public_key",
                )?;
                let sig =
                    fixed::<64>(w.signature.as_slice(), slot, KIND_TX_BOOTSTRAP, "signature")?;
                push_sig(
                    &mut sigs,
                    metrics,
                    KIND_TX_BOOTSTRAP,
                    slot,
                    a_enc,
                    sig,
                    &m,
                    &txid_hex,
                )?;
            }
        }
    }

    Ok(group_into_bundles(
        source,
        sigs,
        max_sigs_per_key,
        key_counter,
    ))
}

fn extract_byron_tx(
    byron_tx: &byron::TxPayload,
    tx_hash: [u8; 32],
    protocol_magic: u64,
    slot: u64,
    metrics: &Metrics,
    sigs: &mut Vec<ExtractedSig>,
) -> Result<(), ExtractError> {
    let txid_hex = hex::encode(tx_hash);
    for twit in byron_tx.witness.iter() {
        let (kind, a_enc, sig_bytes) = match twit {
            byron::Twit::PkWitness(cw) => {
                let (pk, sig) = &cw.0;
                let xpub = fixed::<64>(pk.as_slice(), slot, KIND_BYRON_TX, "pk_witness_pubkey")?;
                let a_enc: [u8; 32] = xpub[..32].try_into().expect("32 of a 64-byte xpub");
                (ByronWitnessKind::PkWitness, a_enc, sig)
            }
            byron::Twit::RedeemWitness(cw) => {
                let (pk, sig) = &cw.0;
                let a_enc = fixed::<32>(pk.as_slice(), slot, KIND_BYRON_TX, "redeem_pubkey")?;
                (ByronWitnessKind::RedeemWitness, a_enc, sig)
            }
            byron::Twit::ScriptWitness(_) | byron::Twit::Other(_, _) => continue,
        };
        let sig64 = fixed::<64>(sig_bytes.as_slice(), slot, KIND_BYRON_TX, "signature")?;
        let m = signed_message(kind, protocol_magic, &tx_hash);
        push_sig(
            sigs,
            metrics,
            KIND_BYRON_TX,
            slot,
            a_enc,
            sig64,
            &m,
            &txid_hex,
        )?;
    }
    Ok(())
}

fn extract_header_sigs(
    block: &MultiEraBlock,
    slot: u64,
    block_hash_hex: &str,
    protocol_magic: u64,
    metrics: &Metrics,
    sigs: &mut Vec<ExtractedSig>,
) -> Result<(), ExtractError> {
    let header = block.header();

    if let Some(bh) = header.as_byron() {
        return extract_byron_header_sigs(
            bh,
            header.cbor(),
            protocol_magic,
            slot,
            block_hash_hex,
            metrics,
            sigs,
        );
    }

    let (issuer_vkey, hot_vkey, seq, kes_period, sigma, body_signature) =
        if let Some(h) = header.as_alonzo() {
            let hb = &h.header_body;
            (
                hb.issuer_vkey.as_slice(),
                hb.operational_cert_hot_vkey.as_slice(),
                hb.operational_cert_sequence_number,
                hb.operational_cert_kes_period,
                hb.operational_cert_sigma.as_slice(),
                h.body_signature.as_slice(),
            )
        } else if let Some(h) = header.as_babbage() {
            let hb = &h.header_body;
            let oc = &hb.operational_cert;
            (
                hb.issuer_vkey.as_slice(),
                oc.operational_cert_hot_vkey.as_slice(),
                oc.operational_cert_sequence_number,
                oc.operational_cert_kes_period,
                oc.operational_cert_sigma.as_slice(),
                h.body_signature.as_slice(),
            )
        } else {
            return Ok(());
        };

    let issuer = fixed::<32>(issuer_vkey, slot, KIND_OPCERT, "issuer_vkey")?;
    let hot = fixed::<32>(hot_vkey, slot, KIND_OPCERT, "hot_vkey")?;
    let sigma64 = fixed::<64>(sigma, slot, KIND_OPCERT, "sigma")?;
    let mut opcert_msg = Vec::with_capacity(32 + 8 + 8);
    opcert_msg.extend_from_slice(&hot);
    opcert_msg.extend_from_slice(&seq.to_be_bytes());
    opcert_msg.extend_from_slice(&kes_period.to_be_bytes());
    push_sig(
        sigs,
        metrics,
        KIND_OPCERT,
        slot,
        issuer,
        sigma64,
        &opcert_msg,
        block_hash_hex,
    )?;

    let header_body_bytes = crate::cbor::first_array_element(header.cbor())
        .map_err(|source| ExtractError::HeaderBody { slot, source })?;

    let block_period = slot / kes::SLOTS_PER_KES_PERIOD;
    let in_tree =
        kes::in_tree_period(slot, kes_period).ok_or(ExtractError::KesPeriodUnderflow {
            slot,
            block_period,
            opcert_start: kes_period,
        })?;
    let leaf = kes::descend_leaf(body_signature, kes::KES_DEPTH, in_tree).ok_or(
        ExtractError::KesDescent {
            slot,
            got: body_signature.len(),
            expected: kes::KES_SIG_LEN,
            period: in_tree,
        },
    )?;
    let r_enc: [u8; 32] = leaf.signature[..32]
        .try_into()
        .expect("32 of a 64-byte leaf sig");
    let s: [u8; 32] = leaf.signature[32..]
        .try_into()
        .expect("32 of a 64-byte leaf sig");
    match verified_sig(
        leaf.pubkey,
        r_enc,
        s,
        header_body_bytes,
        metadata(KIND_KES_LEAF, slot, block_hash_hex),
    ) {
        Some(es) => {
            sigs.push(es);
            metrics
                .sigs_extracted_total
                .with_label_values(&[KIND_KES_LEAF])
                .inc();
            Ok(())
        }
        None => Err(ExtractError::VerifyMismatch {
            slot,
            kind: KIND_KES_LEAF,
            provenance: block_hash_hex.to_string(),
        }),
    }
}

fn extract_byron_header_sigs(
    bh: &byron::BlockHead,
    header_cbor: &[u8],
    protocol_magic: u64,
    slot: u64,
    block_hash_hex: &str,
    metrics: &Metrics,
    sigs: &mut Vec<ExtractedSig>,
) -> Result<(), ExtractError> {
    let (dlg, block_sig) = match &bh.consensus_data.3 {
        byron::BlockSig::DlgSig(d) => (&d.0, &d.1),
        byron::BlockSig::Signature(_) => {
            return Err(ExtractError::UnexpectedByronBlockSig {
                slot,
                variant: "Signature",
            })
        }
        byron::BlockSig::LwdlgSig(_) => {
            return Err(ExtractError::UnexpectedByronBlockSig {
                slot,
                variant: "LwdlgSig",
            })
        }
    };

    let issuer_xpub = fixed::<64>(dlg.issuer.as_slice(), slot, KIND_BYRON_BLOCK, "issuer_xpub")?;
    let delegate_xpub = fixed::<64>(
        dlg.delegate.as_slice(),
        slot,
        KIND_BYRON_BLOCK,
        "delegate_xpub",
    )?;

    let delegate_pk: [u8; 32] = delegate_xpub[..32]
        .try_into()
        .expect("32 of a 64-byte xpub");
    let block_sig64 = fixed::<64>(
        block_sig.as_slice(),
        slot,
        KIND_BYRON_BLOCK,
        "block_signature",
    )?;
    let to_sign = crate::byron::byron_block_to_sign(header_cbor)
        .map_err(|source| ExtractError::ByronToSign { slot, source })?;
    let m_block = crate::byron::byron_block_signed_message(protocol_magic, &issuer_xpub, &to_sign);
    push_sig(
        sigs,
        metrics,
        KIND_BYRON_BLOCK,
        slot,
        delegate_pk,
        block_sig64,
        &m_block,
        block_hash_hex,
    )?;

    let issuer_pk: [u8; 32] = issuer_xpub[..32].try_into().expect("32 of a 64-byte xpub");
    let cert_sig64 = fixed::<64>(
        dlg.certificate.as_slice(),
        slot,
        KIND_BYRON_DLGCERT,
        "cert_signature",
    )?;
    let m_cert = crate::byron::byron_cert_signed_message(protocol_magic, &delegate_xpub, dlg.epoch);
    push_sig(
        sigs,
        metrics,
        KIND_BYRON_DLGCERT,
        slot,
        issuer_pk,
        cert_sig64,
        &m_cert,
        block_hash_hex,
    )?;

    Ok(())
}

pub fn slot_signature_count(bundles: &[Bundle]) -> u64 {
    bundles.iter().map(|b| b.signatures.len() as u64).sum()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn metadata_puts_provenance_under_tx_not_t() {
        let m = metadata(KIND_KES_LEAF, 42, "abcd");
        assert_eq!(m.len(), 3);
        assert_eq!(m.get("k").map(String::as_str), Some("kes_leaf"));
        assert_eq!(m.get("s").map(String::as_str), Some("42"));
        assert_eq!(m.get("tx").map(String::as_str), Some("abcd"));
        assert!(
            !m.contains_key("t"),
            "provenance must be under `tx`, never `t`"
        );
    }

    #[test]
    fn extracts_both_byron_header_sigs_from_real_mainnet_block() {
        let hexed = include_str!("../tests/testdata/byron2.block");
        let bytes = hex::decode(hexed.trim()).expect("valid hex fixture");
        let metrics = crate::metrics::Metrics::new(&prometheus::Registry::new()).expect("metrics");
        let mut counter = PerKeyCounter::default();
        extract_block(
            "cardano",
            0,
            &[0u8; 32],
            &bytes,
            764_824_073,
            &metrics,
            None,
            &mut counter,
        )
        .expect("a real mainnet Byron block must extract — every signature must verify");
        assert_eq!(
            metrics
                .sigs_extracted_total
                .with_label_values(&[KIND_BYRON_BLOCK])
                .get(),
            1,
            "exactly one delegate block signature",
        );
        assert_eq!(
            metrics
                .sigs_extracted_total
                .with_label_values(&[KIND_BYRON_DLGCERT])
                .get(),
            1,
            "exactly one delegation-cert issuer signature",
        );
    }

    #[test]
    fn verified_sig_stamps_message_hex() {
        use ed25519_dalek::{Signer, SigningKey};
        use rand::rngs::OsRng;
        let sk = SigningKey::generate(&mut OsRng);
        let a_enc = sk.verifying_key().to_bytes();
        let m = b"cardano m-persistence vector".to_vec();
        let sig = sk.sign(&m).to_bytes();
        let r_enc: [u8; 32] = sig[..32].try_into().unwrap();
        let s_native: [u8; 32] = sig[32..].try_into().unwrap();
        let extracted = verified_sig(a_enc, r_enc, s_native, &m, HashMap::new())
            .expect("a real ed25519 signature must verify");
        assert_eq!(extracted.metadata.get("m"), Some(&hex::encode(&m)));
    }
}
