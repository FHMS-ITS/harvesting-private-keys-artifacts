use std::collections::{BTreeMap, HashMap};

use biased_nonces_schemas::biased_nonces::v1::{Algo, Bundle, Curve, Signature as PbSignature};

use crate::keycount::PerKeyCounter;

pub struct ExtractedSig {
    pub pubkey: [u8; 32],
    pub r_enc: [u8; 32],
    pub s_be: [u8; 32],
    pub challenge_be: [u8; 32],
    pub nonce_hash_be: [u8; 32],
    pub metadata: HashMap<String, String>,
}

pub fn group_into_bundles(
    source: &str,
    sigs: Vec<ExtractedSig>,
    max_sigs_per_key: Option<u64>,
    key_counter: &mut PerKeyCounter,
) -> Vec<Bundle> {
    let mut by_pubkey: BTreeMap<[u8; 32], Vec<ExtractedSig>> = BTreeMap::new();
    for sig in sigs {
        if !key_counter.allow(sig.pubkey, max_sigs_per_key) {
            continue;
        }
        by_pubkey.entry(sig.pubkey).or_default().push(sig);
    }

    by_pubkey
        .into_iter()
        .map(|(pubkey, sigs)| Bundle {
            pubkey: pubkey.to_vec().into(),
            curve: Curve::Edwards25519 as i32,
            algo: Algo::Eddsa as i32,
            source: source.to_string(),
            pubkey_metadata: HashMap::new(),
            signatures: sigs
                .into_iter()
                .map(|s| PbSignature {
                    msg_hash: s.challenge_be.to_vec().into(),
                    r: s.r_enc.to_vec().into(),
                    s: s.s_be.to_vec().into(),
                    metadata: s.metadata,
                    eddsa_nonce_hash: s.nonce_hash_be.to_vec().into(),
                })
                .collect(),
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sig(pubkey: [u8; 32]) -> ExtractedSig {
        ExtractedSig {
            pubkey,
            r_enc: [1u8; 32],
            s_be: [2u8; 32],
            challenge_be: [3u8; 32],
            nonce_hash_be: [4u8; 32],
            metadata: HashMap::new(),
        }
    }

    #[test]
    fn groups_by_distinct_pubkey() {
        let a = [0xAAu8; 32];
        let b = [0xBBu8; 32];
        let mut key_counter = PerKeyCounter::default();
        let bundles = group_into_bundles(
            "test-source",
            vec![sig(a), sig(b), sig(a)],
            None,
            &mut key_counter,
        );

        assert_eq!(bundles.len(), 2);
        let a_bundle = bundles.iter().find(|b| b.pubkey == a.to_vec()).unwrap();
        assert_eq!(a_bundle.signatures.len(), 2);
        assert_eq!(a_bundle.curve, Curve::Edwards25519 as i32);
        assert_eq!(a_bundle.algo, Algo::Eddsa as i32);
        assert_eq!(a_bundle.source, "test-source");
        for signature in &a_bundle.signatures {
            assert_eq!(
                signature.msg_hash,
                vec![3u8; 32],
                "challenge_be -> msg_hash"
            );
            assert_eq!(signature.r, vec![1u8; 32], "r_enc -> r");
            assert_eq!(signature.s, vec![2u8; 32], "s_be -> s");
            assert_eq!(
                signature.eddsa_nonce_hash,
                vec![4u8; 32],
                "nonce_hash_be -> eddsa_nonce_hash"
            );
        }
    }

    #[test]
    fn per_key_cap_drops_before_bundling() {
        let a = [0xAAu8; 32];
        let mut key_counter = PerKeyCounter::default();
        let bundles = group_into_bundles(
            "test-source",
            vec![sig(a), sig(a), sig(a)],
            Some(2),
            &mut key_counter,
        );
        let a_bundle = bundles.iter().find(|b| b.pubkey == a.to_vec()).unwrap();
        assert_eq!(a_bundle.signatures.len(), 2, "capped at 2, third dropped");
    }
}
