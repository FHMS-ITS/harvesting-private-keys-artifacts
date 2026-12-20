#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EcdsaHash {
    Sha256,
    Sha512,
}

pub fn ecdsa_hash_for_alg(alg: u32) -> Option<EcdsaHash> {
    match alg {
        0x0201 => Some(EcdsaHash::Sha256),
        0x0202 => Some(EcdsaHash::Sha512),
        0x0423 => Some(EcdsaHash::Sha256),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ecdsa_ids_map() {
        assert_eq!(ecdsa_hash_for_alg(0x0201), Some(EcdsaHash::Sha256));
        assert_eq!(ecdsa_hash_for_alg(0x0202), Some(EcdsaHash::Sha512));
        assert_eq!(ecdsa_hash_for_alg(0x0423), Some(EcdsaHash::Sha256));
    }

    #[test]
    fn non_ecdsa_ids_are_none() {
        for rsa_or_dsa in [
            0x0101u32, 0x0102, 0x0103, 0x0104, 0x0301, 0x0421, 0x0425, 0xFFFF,
        ] {
            assert_eq!(ecdsa_hash_for_alg(rsa_or_dsa), None);
        }
    }
}
