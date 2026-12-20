use anyhow::{Context, Result};
use bitcoin::{Amount, Block, OutPoint, TxOut};
use rayon::prelude::*;
use secp256k1::{Secp256k1, Verification};
use std::collections::HashMap;
use std::time::Duration;
use tracing::warn;

use crate::attribute::{attribute_input, Attribution};
use crate::chain::ChainParams;
use crate::classify::classify_input;
use crate::orphan_sink::OrphanSink;
use crate::submit_sink::{SubmitOutcome, SubmitSink};
use crate::types::{OrphanRecord, SigRecord, SpendType};
use crate::utxo::UtxoSet;

#[derive(Debug, Clone, Copy)]
pub struct BlockOutcome {
    pub submit: SubmitOutcome,
    pub verified: usize,
    pub unverified_attempts: usize,
}

#[allow(clippy::too_many_arguments)]
pub fn extract_block<C: Verification + Sync>(
    secp: &Secp256k1<C>,
    utxo: &UtxoSet,
    block: &Block,
    height: u32,
    submit_deadline: Duration,
    sink: &mut dyn SubmitSink,
    orphan_sink: &mut OrphanSink,
    chain: &ChainParams,
) -> Result<BlockOutcome> {
    let extras: HashMap<OutPoint, TxOut> = HashMap::new();
    extract_block_with_extras(
        secp,
        utxo,
        &extras,
        block,
        height,
        submit_deadline,
        sink,
        orphan_sink,
        chain,
    )
}

#[allow(clippy::too_many_arguments)]
pub fn extract_block_with_extras<C: Verification + Sync>(
    secp: &Secp256k1<C>,
    utxo: &UtxoSet,
    extras: &HashMap<OutPoint, TxOut>,
    block: &Block,
    height: u32,
    submit_deadline: Duration,
    sink: &mut dyn SubmitSink,
    orphan_sink: &mut OrphanSink,
    chain: &ChainParams,
) -> Result<BlockOutcome> {
    let (sigs, orphans) = process_block(secp, utxo, extras, block, height, chain);
    let verified = sigs.len();
    let unverified_attempts = orphans
        .iter()
        .filter(|o| o.reason != "missing_prevout")
        .count();
    let submit = sink
        .submit_block(height, &sigs, submit_deadline)
        .with_context(|| format!("submit block {height}"))?;
    for o in &orphans {
        orphan_sink
            .write(o)
            .with_context(|| format!("write orphan for block {height}"))?;
    }
    Ok(BlockOutcome {
        submit,
        verified,
        unverified_attempts,
    })
}

pub fn process_block<C: Verification + Sync>(
    secp: &Secp256k1<C>,
    utxo: &UtxoSet,
    extras: &HashMap<OutPoint, TxOut>,
    block: &Block,
    height: u32,
    chain: &ChainParams,
) -> (Vec<SigRecord>, Vec<OrphanRecord>) {
    let t = block.header.time;

    struct Work<'a> {
        tx: &'a bitcoin::Transaction,
        prevouts: Vec<TxOut>,
    }
    let mut work: Vec<Work> = Vec::with_capacity(block.txdata.len());
    let mut orphans: Vec<OrphanRecord> = Vec::new();

    for (tx_idx, tx) in block.txdata.iter().enumerate() {
        if tx_idx == 0 {
            utxo.add_tx_outputs(tx);
            continue;
        }

        let mut prevouts: Vec<TxOut> = Vec::with_capacity(tx.input.len());
        let mut missing = false;
        for inp in &tx.input {
            match resolve_prevout(utxo, extras, &inp.previous_output) {
                Some(u) => prevouts.push(u),
                None => {
                    missing = true;
                    break;
                }
            }
        }
        if missing {
            warn!(
                "missing_prevout at h={height} tx={}: scanner UTXO regression",
                tx.compute_txid()
            );
            let txid = tx.compute_txid().to_string();
            for (i, inp) in tx.input.iter().enumerate() {
                orphans.push(OrphanRecord {
                    txid: txid.clone(),
                    input_idx: i as u32,
                    blk: height,
                    t,
                    sp: SpendType::Unknown.as_u8(),
                    ht: -1,
                    r: String::new(),
                    s: String::new(),
                    reason: "missing_prevout",
                    candidates: vec![],
                    spk_hex: String::new(),
                    script_sig_hex: hex::encode(inp.script_sig.as_bytes()),
                    witness_hex: inp.witness.iter().map(hex::encode).collect(),
                    h_tried: vec![],
                });
            }
        } else {
            work.push(Work { tx, prevouts });
        }
        for inp in &tx.input {
            utxo.remove_spent(&inp.previous_output);
        }
        utxo.add_tx_outputs(tx);
    }

    let partials: Vec<(Vec<SigRecord>, Vec<OrphanRecord>)> = work
        .par_iter()
        .map(|w| {
            let mut lsigs: Vec<SigRecord> = Vec::new();
            let mut lorphans: Vec<OrphanRecord> = Vec::new();
            for (i, (inp, spent)) in w.tx.input.iter().zip(w.prevouts.iter()).enumerate() {
                let ci = match classify_input(spent, inp) {
                    Some(c) => c,
                    None => continue,
                };
                for attr in attribute_input(secp, w.tx, &w.prevouts, height, t, i, &ci, chain) {
                    match attr {
                        Attribution::Attributed(s) => lsigs.push(s),
                        Attribution::Orphan(o) => lorphans.push(o),
                    }
                }
            }
            (lsigs, lorphans)
        })
        .collect();

    let total_sigs: usize = partials.iter().map(|(s, _)| s.len()).sum();
    let mut sigs: Vec<SigRecord> = Vec::with_capacity(total_sigs);
    for (s, o) in partials {
        sigs.extend(s);
        orphans.extend(o);
    }
    (sigs, orphans)
}

fn resolve_prevout(
    utxo: &UtxoSet,
    extras: &HashMap<OutPoint, TxOut>,
    op: &OutPoint,
) -> Option<TxOut> {
    if let Some(u) = utxo.get(op) {
        return Some(TxOut {
            value: Amount::from_sat(u.value),
            script_pubkey: u.script,
        });
    }
    extras.get(op).cloned()
}
