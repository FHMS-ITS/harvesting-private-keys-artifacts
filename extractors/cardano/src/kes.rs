pub const KES_DEPTH: u32 = 6;
pub const KES_SIG_LEN: usize = 64 + (KES_DEPTH as usize) * 64;
pub const KES_LEAF_SIG_LEN: usize = 64;
pub const SLOTS_PER_KES_PERIOD: u64 = 129_600;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KesLeaf {
    pub pubkey: [u8; 32],
    pub signature: [u8; 64],
}

pub fn in_tree_period(slot: u64, opcert_start_period: u64) -> Option<u64> {
    (slot / SLOTS_PER_KES_PERIOD).checked_sub(opcert_start_period)
}

pub fn descend_leaf(sig: &[u8], depth: u32, period: u64) -> Option<KesLeaf> {
    let total: u64 = 1u64 << depth;
    let expected_len = KES_LEAF_SIG_LEN + (depth as usize) * 64;
    if period >= total || sig.len() != expected_len {
        return None;
    }

    let mut period = period;
    let mut leaf_pk = [0u8; 32];
    let mut d = depth;
    while d > 0 {
        let end = KES_LEAF_SIG_LEN + (d as usize) * 64;
        let lhs = &sig[end - 64..end - 32];
        let rhs = &sig[end - 32..end];
        let half = 1u64 << (d - 1);
        if period < half {
            leaf_pk.copy_from_slice(lhs);
        } else {
            leaf_pk.copy_from_slice(rhs);
            period -= half;
        }
        d -= 1;
    }

    let mut signature = [0u8; 64];
    signature.copy_from_slice(&sig[..KES_LEAF_SIG_LEN]);
    Some(KesLeaf {
        pubkey: leaf_pk,
        signature,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::Engine;

    const KES_VEC_P0_B64: &str = concat!(
        "v8WqzZQQ8DuHdjBXjBd522OI+hRBVTQI8rxzR//dmIX1EuELkqc1k13Z/GMfKlmACXcOq3Kmkmrq",
        "CJq26KEdBxv0ussb5qxf9qK6H5o6gzJCXgnCAYudoBPJtGrhpLaQ+TJKz2tE2ybelt2C4ligsZ+B",
        "KhgTKElV5j/btMjs+XGgRIpqCQu/ZcEFLjmVte50liarWiSE99dn514tqCivl+Mm54ifQDcsm/fE",
        "Is5PA53hgeU1TSarvYLIyuY+Zu1DaMb+vO0Yr3eiBNebVwvEJfnzsfaMNp+CcKnOl6sSTm4c4ptw",
        "nk5FEqnba7f4UXx8TJs6oMu1FqEoITtTwjcXLO8hLdjiLPpC06YEglBgPH90PRWIb7YP8iQHo3sa",
        "ZjEcl0gBCNEujIwnivyzaOYaV98W6UWUJG+fPtvExEYaxmLfzofN2u2k8xP1uR/k6NwT+4idQr8E",
        "ymTL7KPl5xq2g0Hy6h4vcaW//ZdWrvwjDxqtQ4EHK6xHVhH/PWT5ps+1CzGDU8bG/8KyeQe7URj1",
        "LZtgMeT25p1i0ghVPjXAmalMFmWn66zNM3gXW8VJDZ1bQU1m8VZZCUku1BXL9tejXg=="
    );
    const KES_VEC_P5_B64: &str = concat!(
        "tjkIflbb38ro69oY2r13dZh0ObluaUKCZW2VzNnDEhHW7MvLoBJO5pickrpPQrUns7MJJttJ/f28",
        "mnQAWLm3A6iDzJgwDu3+NPK6H7RGnNF6WDFI2IlmyRLDaIZkxHY9LwKiCvK1OlNOuQpsk50ivhj3",
        "IZAQDYytidGVnO9RbnGsbFgDyPgiByVIv6XnJFR0wFamphChrDieShL8eI5lqeo9itkDE/pXSbVm",
        "+Hh1Urlwu+nZjUhwg5++aBto/R2caMb+vO0Yr3eiBNebVwvEJfnzsfaMNp+CcKnOl6sSTm4c4ptw",
        "nk5FEqnba7f4UXx8TJs6oMu1FqEoITtTwjcXLO8hLdjiLPpC06YEglBgPH90PRWIb7YP8iQHo3sa",
        "ZjEcl0gBCNEujIwnivyzaOYaV98W6UWUJG+fPtvExEYaxmLfzofN2u2k8xP1uR/k6NwT+4idQr8E",
        "ymTL7KPl5xq2g0Hy6h4vcaW//ZdWrvwjDxqtQ4EHK6xHVhH/PWT5ps+1CzGDU8bG/8KyeQe7URj1",
        "LZtgMeT25p1i0ghVPjXAmalMFmWn66zNM3gXW8VJDZ1bQU1m8VZZCUku1BXL9tejXg=="
    );

    fn decode(b64: &str) -> Vec<u8> {
        base64::engine::general_purpose::STANDARD
            .decode(b64)
            .expect("embedded KES vector is valid base64")
    }

    fn leaf_verifies(leaf: &KesLeaf, message: &[u8]) -> bool {
        let r_enc: [u8; 32] = leaf.signature[..32].try_into().unwrap();
        let s: [u8; 32] = leaf.signature[32..].try_into().unwrap();
        extractor_common::eddsa::verify(&r_enc, &leaf.pubkey, &s, message)
    }

    #[test]
    fn descent_recovers_verifying_leaf_from_real_vectors() {
        let msg = b"test message";
        for (b64, period) in [(KES_VEC_P0_B64, 0u64), (KES_VEC_P5_B64, 5u64)] {
            let blob = decode(b64);
            assert_eq!(blob.len(), KES_SIG_LEN, "vector is a Sum6Kes blob");
            let leaf =
                descend_leaf(&blob, KES_DEPTH, period).expect("in-range period recovers a leaf");
            assert!(
                leaf_verifies(&leaf, msg),
                "recovered leaf must verify at period {period}"
            );
        }
    }

    #[test]
    fn distinct_periods_select_distinct_leaf_keys() {
        let leaf0 = descend_leaf(&decode(KES_VEC_P0_B64), KES_DEPTH, 0).unwrap();
        let leaf5 = descend_leaf(&decode(KES_VEC_P5_B64), KES_DEPTH, 5).unwrap();
        assert_ne!(leaf0.pubkey, leaf5.pubkey);
    }

    #[test]
    fn out_of_range_period_is_none() {
        let blob = decode(KES_VEC_P0_B64);
        assert!(descend_leaf(&blob, KES_DEPTH, 64).is_none());
        assert!(descend_leaf(&blob, KES_DEPTH, 1 << KES_DEPTH).is_none());
    }

    #[test]
    fn wrong_length_blob_is_none() {
        assert!(descend_leaf(&[0u8; 100], KES_DEPTH, 0).is_none());
        assert!(descend_leaf(&[0u8; KES_SIG_LEN], KES_DEPTH + 1, 0).is_none());
    }

    #[test]
    fn in_tree_period_subtracts_opcert_start() {
        assert_eq!(in_tree_period(5 * SLOTS_PER_KES_PERIOD, 2), Some(3));
        assert_eq!(in_tree_period(SLOTS_PER_KES_PERIOD, 9), None);
    }
}
