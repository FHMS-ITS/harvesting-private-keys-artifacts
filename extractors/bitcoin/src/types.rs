use serde::{Deserialize, Serialize};
use serde_bytes::ByteBuf;

use crate::classify::SigAlgo;

#[repr(u8)]
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum SpendType {
    TaprootKey = 0,
    TaprootScript = 1,
    P2pk = 10,
    P2pkh = 11,
    P2sh = 12,
    P2wpkh = 13,
    P2wsh = 14,
    P2shP2wpkh = 15,
    P2shP2wsh = 16,
    Unknown = 17,
    BareMultisig = 18,
}

impl SpendType {
    pub fn as_u8(self) -> u8 {
        self as u8
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SigRecord {
    pub q: ByteBuf,
    pub algo: SigAlgo,
    pub h: ByteBuf,
    pub r: ByteBuf,
    pub s: ByteBuf,
    pub tx: ByteBuf,
    pub blk: u32,
    pub t: u32,
    pub sp: u8,
    pub ht: u8,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OrphanRecord {
    pub txid: String,
    pub input_idx: u32,
    pub blk: u32,
    pub t: u32,
    pub sp: u8,
    pub ht: i16,
    pub r: String,
    pub s: String,
    pub reason: &'static str,
    pub candidates: Vec<String>,
    pub spk_hex: String,
    pub script_sig_hex: String,
    pub witness_hex: Vec<String>,
    pub h_tried: Vec<String>,
}
