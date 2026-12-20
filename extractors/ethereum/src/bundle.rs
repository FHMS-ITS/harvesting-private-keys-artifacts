use crate::sink::pb;
use std::collections::HashMap;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SigKind {
    OuterTx,
    Auth7702 { auth_index: u32, auth_chain_id: u64 },
}

#[derive(Debug, Clone)]
pub struct ExtractedSig {
    pub pubkey_compressed: [u8; 33],
    pub msg_hash: [u8; 32],
    pub r: [u8; 32],
    pub s: [u8; 32],
    pub tx_hash: [u8; 32],
    pub block_number: u64,
    pub kind: SigKind,
}

pub fn assemble_block(
    source: &str,
    sigs: impl IntoIterator<Item = ExtractedSig>,
) -> Vec<pb::Bundle> {
    let mut bundles: Vec<pb::Bundle> = Vec::new();
    let mut index: HashMap<[u8; 33], usize> = HashMap::new();

    for sig in sigs {
        let metadata = build_metadata(&sig);
        let signature = pb::Signature {
            msg_hash: sig.msg_hash.to_vec(),
            r: sig.r.to_vec(),
            s: sig.s.to_vec(),
            metadata,
            eddsa_nonce_hash: Default::default(),
        };
        if let Some(idx) = index.get(&sig.pubkey_compressed).copied() {
            bundles[idx].signatures.push(signature);
        } else {
            let bundle = pb::Bundle {
                pubkey: sig.pubkey_compressed.to_vec(),
                curve: pb::Curve::Secp256k1 as i32,
                algo: pb::Algo::Ecdsa as i32,
                source: source.to_string(),
                pubkey_metadata: Default::default(),
                signatures: vec![signature],
            };
            index.insert(sig.pubkey_compressed, bundles.len());
            bundles.push(bundle);
        }
    }
    bundles
}

fn build_metadata(sig: &ExtractedSig) -> std::collections::HashMap<String, String> {
    let mut m = std::collections::HashMap::with_capacity(4);
    m.insert("id".to_string(), hex::encode(sig.tx_hash));
    m.insert("blk".to_string(), sig.block_number.to_string());
    if let SigKind::Auth7702 {
        auth_index,
        auth_chain_id,
    } = sig.kind
    {
        m.insert("a".to_string(), auth_index.to_string());
        m.insert("c".to_string(), auth_chain_id.to_string());
    }
    m
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pk(b: u8) -> [u8; 33] {
        let mut out = [0u8; 33];
        out[0] = 0x02;
        out[1] = b;
        out
    }

    fn b32(b: u8) -> [u8; 32] {
        [b; 32]
    }

    fn outer(pubkey: u8, blk: u64, tx: u8) -> ExtractedSig {
        ExtractedSig {
            pubkey_compressed: pk(pubkey),
            msg_hash: b32(0x11),
            r: b32(0x22),
            s: b32(0x33),
            tx_hash: b32(tx),
            block_number: blk,
            kind: SigKind::OuterTx,
        }
    }

    fn auth(pubkey: u8, blk: u64, tx: u8, idx: u32, cid: u64) -> ExtractedSig {
        ExtractedSig {
            pubkey_compressed: pk(pubkey),
            msg_hash: b32(0x11),
            r: b32(0x22),
            s: b32(0x33),
            tx_hash: b32(tx),
            block_number: blk,
            kind: SigKind::Auth7702 {
                auth_index: idx,
                auth_chain_id: cid,
            },
        }
    }

    #[test]
    fn groups_by_pubkey_preserving_first_sighting_order() {
        let block_sigs = vec![
            outer(0xAA, 100, 0x01),
            outer(0xBB, 100, 0x02),
            outer(0xAA, 100, 0x03),
        ];
        let bundles = assemble_block("eth-mainnet", block_sigs);
        assert_eq!(bundles.len(), 2);
        assert_eq!(&bundles[0].pubkey[..], pk(0xAA).as_slice());
        assert_eq!(bundles[0].signatures.len(), 2);
        assert_eq!(&bundles[1].pubkey[..], pk(0xBB).as_slice());
        assert_eq!(bundles[1].signatures.len(), 1);
        for bundle in &bundles {
            assert_eq!(bundle.source, "eth-mainnet");
            assert_eq!(bundle.curve, pb::Curve::Secp256k1 as i32);
            assert_eq!(bundle.algo, pb::Algo::Ecdsa as i32);
        }
    }

    #[test]
    fn outer_tx_metadata_has_blk_and_id_only() {
        let bundles = assemble_block("eth-mainnet", vec![outer(0xCC, 999, 0x77)]);
        let metadata = &bundles[0].signatures[0].metadata;
        assert_eq!(metadata.len(), 2);
        assert_eq!(metadata.get("blk").map(|s| s.as_str()), Some("999"));
        assert_eq!(
            metadata.get("id").map(|s| s.as_str()),
            Some(hex::encode([0x77; 32]).as_str())
        );
        assert!(!metadata.contains_key("a"));
        assert!(!metadata.contains_key("c"));
        assert!(!metadata.contains_key("b"));
        assert!(!metadata.contains_key("t"));
    }

    #[test]
    fn auth_metadata_has_blk_id_a_and_c() {
        let bundles = assemble_block("eth-mainnet", vec![auth(0xDD, 123, 0x88, 7, 0)]);
        let metadata = &bundles[0].signatures[0].metadata;
        assert_eq!(metadata.len(), 4);
        assert_eq!(metadata.get("blk").map(|s| s.as_str()), Some("123"));
        assert_eq!(metadata.get("a").map(|s| s.as_str()), Some("7"));
        assert_eq!(metadata.get("c").map(|s| s.as_str()), Some("0"));
        assert!(metadata.contains_key("id"));
    }
}
