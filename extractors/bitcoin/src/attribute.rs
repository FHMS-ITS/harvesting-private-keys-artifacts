use bitcoin::hashes::Hash;
use bitcoin::sighash::{EcdsaSighashType, Prevouts, SighashCache, TapSighashType};
use bitcoin::{Amount, Transaction, TxOut};
use secp256k1::{ecdsa, schnorr, Message, PublicKey, Secp256k1, XOnlyPublicKey};
use serde_bytes::ByteBuf;

use crate::chain::ChainParams;
use crate::classify::{ClassifiedInput, SigAlgo, SighashSpec};
use crate::forkid::forkid_sighash;
use crate::types::{OrphanRecord, SigRecord};

pub enum Attribution {
    Attributed(SigRecord),
    Orphan(OrphanRecord),
}

enum NormPubkey {
    Schnorr { bytes: Vec<u8>, key: XOnlyPublicKey },
    Ecdsa { bytes: Vec<u8>, key: PublicKey },
}

struct DiagCtx {
    spk_hex: String,
    script_sig_hex: String,
    witness_hex: Vec<String>,
}

#[allow(clippy::too_many_arguments)]
pub fn attribute_input<C: secp256k1::Verification>(
    secp: &Secp256k1<C>,
    tx: &Transaction,
    prevouts: &[TxOut],
    blk: u32,
    t: u32,
    input_idx: usize,
    ci: &ClassifiedInput,
    chain: &ChainParams,
) -> Vec<Attribution> {
    let txid = tx.compute_txid();
    let txid_internal: [u8; 32] = txid.to_raw_hash().to_byte_array();
    let txid_display = txid.to_string();
    let mut out = Vec::with_capacity(ci.sigs.len());

    let txin = &tx.input[input_idx];
    let diag = DiagCtx {
        spk_hex: hex::encode(prevouts[input_idx].script_pubkey.as_bytes()),
        script_sig_hex: hex::encode(txin.script_sig.as_bytes()),
        witness_hex: txin.witness.iter().map(hex::encode).collect(),
    };

    if let Some(reason) = ci.skip_reason {
        for sig in &ci.sigs {
            let (r_hex, s_hex, ht_opt) = split_sig_for_orphan(ci.algo, sig);
            out.push(Attribution::Orphan(OrphanRecord {
                txid: txid_display.clone(),
                input_idx: input_idx as u32,
                blk,
                t,
                sp: ci.sp.as_u8(),
                ht: ht_opt.map(|b| b as i16).unwrap_or(-1),
                r: r_hex,
                s: s_hex,
                reason,
                candidates: ci.candidates.iter().map(hex::encode).collect(),
                spk_hex: diag.spk_hex.clone(),
                script_sig_hex: diag.script_sig_hex.clone(),
                witness_hex: diag.witness_hex.clone(),
                h_tried: vec![],
            }));
        }
        return out;
    }

    let candidates: Vec<NormPubkey> = match ci.algo {
        SigAlgo::Schnorr => ci
            .candidates
            .iter()
            .filter_map(|c| {
                if c.len() != 32 {
                    return None;
                }
                XOnlyPublicKey::from_slice(c)
                    .ok()
                    .map(|key| NormPubkey::Schnorr {
                        bytes: c.clone(),
                        key,
                    })
            })
            .collect(),
        SigAlgo::Ecdsa => ci
            .candidates
            .iter()
            .filter_map(|c| {
                PublicKey::from_slice(c).ok().map(|key| NormPubkey::Ecdsa {
                    bytes: key.serialize().to_vec(),
                    key,
                })
            })
            .collect(),
    };

    let mut cache = SighashCache::new(tx);

    for sig_bytes in &ci.sigs {
        out.push(attribute_one_sig(
            secp,
            tx,
            &mut cache,
            prevouts,
            blk,
            t,
            input_idx,
            ci,
            chain,
            &candidates,
            sig_bytes,
            &txid_internal,
            &txid_display,
            &diag,
        ));
    }
    out
}

#[allow(clippy::too_many_arguments)]
fn attribute_one_sig<C: secp256k1::Verification>(
    secp: &Secp256k1<C>,
    tx: &Transaction,
    cache: &mut SighashCache<&Transaction>,
    prevouts: &[TxOut],
    blk: u32,
    t: u32,
    input_idx: usize,
    ci: &ClassifiedInput,
    chain: &ChainParams,
    candidates: &[NormPubkey],
    sig_bytes: &[u8],
    txid_internal: &[u8; 32],
    txid_display: &str,
    diag: &DiagCtx,
) -> Attribution {
    let (r_hex, s_hex, ht_opt) = split_sig_for_orphan(ci.algo, sig_bytes);
    let orphan = |reason: &'static str, h_tried: Vec<String>| {
        Attribution::Orphan(OrphanRecord {
            txid: txid_display.to_string(),
            input_idx: input_idx as u32,
            blk,
            t,
            sp: ci.sp.as_u8(),
            ht: ht_opt.map(|b| b as i16).unwrap_or(-1),
            r: r_hex.clone(),
            s: s_hex.clone(),
            reason,
            candidates: ci.candidates.iter().map(hex::encode).collect(),
            spk_hex: diag.spk_hex.clone(),
            script_sig_hex: diag.script_sig_hex.clone(),
            witness_hex: diag.witness_hex.clone(),
            h_tried,
        })
    };

    match ci.algo {
        SigAlgo::Ecdsa => {
            let ht = match ht_opt {
                Some(h) => h,
                None => return orphan("invalid_hashtype", vec![]),
            };
            if sig_bytes.is_empty() {
                return orphan("bad_der", vec![]);
            }
            let der = &sig_bytes[..sig_bytes.len() - 1];
            let sig = match ecdsa::Signature::from_der_lax(der) {
                Ok(s) => s,
                Err(_) => return orphan("bad_der", vec![]),
            };
            let compact = sig.serialize_compact();
            let r_bytes: Vec<u8> = compact[..32].to_vec();
            let s_bytes: Vec<u8> = compact[32..].to_vec();
            let mut sig_norm = sig;
            sig_norm.normalize_s();

            let sighash = match chain.forkid_at(blk) {
                Some(fork_id) => {
                    match forkid_ecdsa_sighash(tx, prevouts, input_idx, &ci.sighash, ht, fork_id) {
                        Some(h) => h,
                        None => return orphan("sighash_error", vec![]),
                    }
                }
                None => {
                    let sighash_type = match EcdsaSighashType::from_standard(ht as u32) {
                        Ok(t) => t,
                        Err(_) => return orphan("invalid_hashtype", vec![]),
                    };
                    match compute_ecdsa_sighash(
                        cache,
                        prevouts,
                        input_idx,
                        &ci.sighash,
                        sighash_type,
                    ) {
                        Some(h) => h,
                        None => return orphan("sighash_error", vec![]),
                    }
                }
            };
            let msg = Message::from_digest(sighash);

            for cand in candidates {
                let NormPubkey::Ecdsa { bytes, key } = cand else {
                    continue;
                };
                if secp.verify_ecdsa(&msg, &sig_norm, key).is_ok() {
                    return Attribution::Attributed(SigRecord {
                        q: ByteBuf::from(bytes.clone()),
                        algo: SigAlgo::Ecdsa,
                        h: ByteBuf::from(sighash.to_vec()),
                        r: ByteBuf::from(r_bytes),
                        s: ByteBuf::from(s_bytes),
                        tx: ByteBuf::from(txid_internal.to_vec()),
                        blk,
                        t,
                        sp: ci.sp.as_u8(),
                        ht,
                    });
                }
            }
            orphan("no_candidate_verified", vec![hex::encode(sighash)])
        }

        SigAlgo::Schnorr => {
            let (sig_core, ht) = match sig_bytes.len() {
                64 => (sig_bytes, 0u8),
                65 => (&sig_bytes[..64], sig_bytes[64]),
                _ => return orphan("bad_schnorr_sig", vec![]),
            };
            let sighash_type = match TapSighashType::from_consensus_u8(ht) {
                Ok(t) => t,
                Err(_) => return orphan("invalid_hashtype", vec![]),
            };
            let schnorr_sig = match schnorr::Signature::from_slice(sig_core) {
                Ok(s) => s,
                Err(_) => return orphan("bad_schnorr_sig", vec![]),
            };
            let r_bytes: Vec<u8> = sig_core[..32].to_vec();
            let s_bytes: Vec<u8> = sig_core[32..64].to_vec();

            let prevouts_all = Prevouts::All(prevouts);

            let sighashes: Vec<[u8; 32]> = match &ci.sighash {
                SighashSpec::TaprootKey { annex } => {
                    let annex_arg = annex.as_deref().map(|b| {
                        bitcoin::sighash::Annex::new(b)
                            .expect("classify.rs only stores annex bytes that begin with 0x50")
                    });
                    match cache.taproot_signature_hash(
                        input_idx,
                        &prevouts_all,
                        annex_arg,
                        None,
                        sighash_type,
                    ) {
                        Ok(h) => vec![h.to_raw_hash().to_byte_array()],
                        Err(_) => return orphan("sighash_error", vec![]),
                    }
                }
                SighashSpec::TaprootScript {
                    leaf_hash,
                    codesep_positions,
                    annex,
                } => {
                    let mut positions: Vec<u32> = vec![u32::MAX];
                    positions.extend(codesep_positions.iter().copied());
                    let mut out = Vec::with_capacity(positions.len());
                    for cp in positions {
                        let annex_arg = annex.as_deref().map(|b| {
                            bitcoin::sighash::Annex::new(b)
                                .expect("classify.rs only stores annex bytes that begin with 0x50")
                        });
                        match cache.taproot_signature_hash(
                            input_idx,
                            &prevouts_all,
                            annex_arg,
                            Some((*leaf_hash, cp)),
                            sighash_type,
                        ) {
                            Ok(h) => out.push(h.to_raw_hash().to_byte_array()),
                            Err(_) => continue,
                        }
                    }
                    if out.is_empty() {
                        return orphan("sighash_error", vec![]);
                    }
                    out
                }
                _ => return orphan("sighash_error", vec![]),
            };

            for sighash in &sighashes {
                let msg = Message::from_digest(*sighash);
                for cand in candidates {
                    let NormPubkey::Schnorr { bytes, key } = cand else {
                        continue;
                    };
                    if secp.verify_schnorr(&schnorr_sig, &msg, key).is_ok() {
                        return Attribution::Attributed(SigRecord {
                            q: ByteBuf::from(bytes.clone()),
                            algo: SigAlgo::Schnorr,
                            h: ByteBuf::from(sighash.to_vec()),
                            r: ByteBuf::from(r_bytes),
                            s: ByteBuf::from(s_bytes),
                            tx: ByteBuf::from(txid_internal.to_vec()),
                            blk,
                            t,
                            sp: ci.sp.as_u8(),
                            ht,
                        });
                    }
                }
            }
            let h_tried: Vec<String> = sighashes.iter().map(hex::encode).collect();
            orphan("no_candidate_verified", h_tried)
        }
    }
}

fn forkid_ecdsa_sighash(
    tx: &Transaction,
    prevouts: &[TxOut],
    input_idx: usize,
    spec: &SighashSpec,
    hashtype_byte: u8,
    fork_id: u32,
) -> Option<[u8; 32]> {
    let script_code = match spec {
        SighashSpec::Legacy { script_code } => script_code.as_script(),
        SighashSpec::P2wpkh { .. }
        | SighashSpec::P2wsh { .. }
        | SighashSpec::TaprootKey { .. }
        | SighashSpec::TaprootScript { .. } => return None,
    };
    let value = prevouts[input_idx].value.to_sat();
    Some(forkid_sighash(
        tx,
        input_idx,
        script_code,
        value,
        hashtype_byte,
        fork_id,
    ))
}

fn compute_ecdsa_sighash(
    cache: &mut SighashCache<&Transaction>,
    prevouts: &[TxOut],
    input_idx: usize,
    spec: &SighashSpec,
    sighash_type: EcdsaSighashType,
) -> Option<[u8; 32]> {
    match spec {
        SighashSpec::Legacy { script_code } => {
            let h = cache
                .legacy_signature_hash(input_idx, script_code, sighash_type.to_u32())
                .ok()?;
            Some(h.to_raw_hash().to_byte_array())
        }
        SighashSpec::P2wpkh { spk, value } => {
            let h = cache
                .p2wpkh_signature_hash(input_idx, spk, Amount::from_sat(*value), sighash_type)
                .ok()?;
            Some(h.to_raw_hash().to_byte_array())
        }
        SighashSpec::P2wsh {
            witness_script,
            value,
        } => {
            let h = cache
                .p2wsh_signature_hash(
                    input_idx,
                    witness_script,
                    Amount::from_sat(*value),
                    sighash_type,
                )
                .ok()?;
            Some(h.to_raw_hash().to_byte_array())
        }
        SighashSpec::TaprootKey { .. } | SighashSpec::TaprootScript { .. } => {
            let _ = prevouts;
            None
        }
    }
}

fn split_sig_for_orphan(algo: SigAlgo, sig_bytes: &[u8]) -> (String, String, Option<u8>) {
    match algo {
        SigAlgo::Schnorr => match sig_bytes.len() {
            64 => (
                hex::encode(&sig_bytes[..32]),
                hex::encode(&sig_bytes[32..]),
                Some(0),
            ),
            65 => (
                hex::encode(&sig_bytes[..32]),
                hex::encode(&sig_bytes[32..64]),
                Some(sig_bytes[64]),
            ),
            _ => (String::new(), String::new(), None),
        },
        SigAlgo::Ecdsa => {
            if sig_bytes.is_empty() {
                return (String::new(), String::new(), None);
            }
            let ht = sig_bytes[sig_bytes.len() - 1];
            let der = &sig_bytes[..sig_bytes.len() - 1];
            match ecdsa::Signature::from_der_lax(der) {
                Ok(sig) => {
                    let compact = sig.serialize_compact();
                    (
                        hex::encode(&compact[..32]),
                        hex::encode(&compact[32..]),
                        Some(ht),
                    )
                }
                Err(_) => (hex::encode(der), String::new(), Some(ht)),
            }
        }
    }
}
