use bitcoin::{OutPoint, ScriptBuf, Transaction};
use dashmap::DashMap;

#[derive(Debug, Clone)]
pub struct Utxo {
    pub script: ScriptBuf,
    pub value: u64,
}

pub struct UtxoSet {
    pub map: DashMap<OutPoint, Utxo>,
}

impl UtxoSet {
    pub fn with_capacity(cap: usize) -> Self {
        Self {
            map: DashMap::with_capacity(cap),
        }
    }

    pub fn get(&self, op: &OutPoint) -> Option<Utxo> {
        self.map.get(op).map(|e| e.value().clone())
    }

    pub fn add_tx_outputs(&self, tx: &Transaction) {
        let txid = tx.compute_txid();
        for (vout, out) in tx.output.iter().enumerate() {
            self.map.insert(
                OutPoint {
                    txid,
                    vout: vout as u32,
                },
                Utxo {
                    script: out.script_pubkey.clone(),
                    value: out.value.to_sat(),
                },
            );
        }
    }

    pub fn remove_spent(&self, op: &OutPoint) -> Option<Utxo> {
        self.map.remove(op).map(|(_, v)| v)
    }
}
