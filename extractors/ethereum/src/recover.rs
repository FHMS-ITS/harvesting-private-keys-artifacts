use alloy_primitives::{Address, B256};
use k256::ecdsa::{RecoveryId, Signature, VerifyingKey};
use sha3::{Digest, Keccak256};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum RecoverError {
    #[error("signature parse failed: {0}")]
    Signature(String),
    #[error("y_parity must be 0 or 1, got {0}")]
    YParity(u8),
    #[error("ecdsa recover: {0}")]
    Recover(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecoveredSigner {
    pub pubkey_compressed: [u8; 33],
    pub pubkey_uncompressed: [u8; 65],
    pub address: Address,
}

pub fn recover_signer(
    msg_hash: B256,
    r: [u8; 32],
    s: [u8; 32],
    y_parity: u8,
) -> Result<RecoveredSigner, RecoverError> {
    if y_parity > 1 {
        return Err(RecoverError::YParity(y_parity));
    }
    let mut rs = [0u8; 64];
    rs[..32].copy_from_slice(&r);
    rs[32..].copy_from_slice(&s);
    let sig = Signature::from_slice(&rs).map_err(|e| RecoverError::Signature(e.to_string()))?;
    let (sig, y_parity) = match sig.normalize_s() {
        Some(low_s) => (low_s, y_parity ^ 1),
        None => (sig, y_parity),
    };
    let rid = RecoveryId::try_from(y_parity)
        .expect("y_parity bounded to {0, 1} by the guard + parity flip");
    let vk = VerifyingKey::recover_from_prehash(msg_hash.as_slice(), &sig, rid)
        .map_err(|e| RecoverError::Recover(e.to_string()))?;

    let uncompressed = vk.to_encoded_point(false);
    let uncompressed_bytes: [u8; 65] = uncompressed
        .as_bytes()
        .try_into()
        .expect("k256 uncompressed point is 65 bytes by spec");
    let compressed = vk.to_encoded_point(true);
    let compressed_bytes: [u8; 33] = compressed
        .as_bytes()
        .try_into()
        .expect("k256 compressed secp256k1 point is 33 bytes");

    let mut hasher = Keccak256::new();
    hasher.update(&uncompressed_bytes[1..]);
    let digest = hasher.finalize();
    let mut addr = [0u8; 20];
    addr.copy_from_slice(&digest[12..]);
    let address = Address::from(addr);

    Ok(RecoveredSigner {
        pubkey_compressed: compressed_bytes,
        pubkey_uncompressed: uncompressed_bytes,
        address,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use k256::ecdsa::{signature::hazmat::PrehashSigner, SigningKey};
    use sha3::{Digest, Keccak256};

    fn test_signing_key(seed: u64) -> SigningKey {
        use sha2::{Digest, Sha256};
        let hash: [u8; 32] = Sha256::digest(seed.to_be_bytes()).into();
        SigningKey::from_bytes(&hash.into()).expect("sha256 output is a valid secp256k1 scalar")
    }

    fn test_msg_hash(seed: u64) -> B256 {
        use sha2::{Digest, Sha256};
        let hash: [u8; 32] = Sha256::digest(seed.to_be_bytes()).into();
        B256::from_slice(&hash)
    }

    #[test]
    fn round_trip_matches_signing_key() {
        let sk = test_signing_key(55_001);
        let vk_expected = sk.verifying_key();

        let msg_hash = test_msg_hash(55_002);
        let (sig, rid): (Signature, RecoveryId) =
            sk.sign_prehash(msg_hash.as_slice()).expect("sign prehash");
        let bytes = sig.to_bytes();
        let mut r = [0u8; 32];
        let mut s = [0u8; 32];
        r.copy_from_slice(&bytes[..32]);
        s.copy_from_slice(&bytes[32..]);

        let recovered = recover_signer(msg_hash, r, s, u8::from(rid)).expect("recover");

        assert_eq!(
            recovered.pubkey_compressed.as_slice(),
            vk_expected.to_encoded_point(true).as_bytes(),
            "compressed pubkey mismatch",
        );

        let uncompressed = vk_expected.to_encoded_point(false);
        let mut h = Keccak256::new();
        h.update(&uncompressed.as_bytes()[1..]);
        let digest = h.finalize();
        let mut expected_addr = [0u8; 20];
        expected_addr.copy_from_slice(&digest[12..]);
        assert_eq!(recovered.address, Address::from(expected_addr));
    }

    #[test]
    fn wrong_y_parity_recovers_different_address() {
        let sk = test_signing_key(77_001);
        let msg_hash = test_msg_hash(77_002);
        let (sig, rid): (Signature, RecoveryId) =
            sk.sign_prehash(msg_hash.as_slice()).expect("sign prehash");
        let bytes = sig.to_bytes();
        let mut r = [0u8; 32];
        let mut s = [0u8; 32];
        r.copy_from_slice(&bytes[..32]);
        s.copy_from_slice(&bytes[32..]);

        let good = recover_signer(msg_hash, r, s, u8::from(rid)).expect("good recover");
        let flipped_parity = if u8::from(rid) == 0 { 1 } else { 0 };
        let bad = recover_signer(msg_hash, r, s, flipped_parity).expect("flipped recover");
        assert_ne!(
            good.address, bad.address,
            "flipping y_parity must recover a different address",
        );
    }

    #[test]
    fn recovers_high_s_signature_without_renormalizing() {
        use k256::elliptic_curve::ff::PrimeField;
        let sk = test_signing_key(88_001);
        let msg_hash = test_msg_hash(88_002);
        let (sig, rid): (Signature, RecoveryId) =
            sk.sign_prehash(msg_hash.as_slice()).expect("sign prehash");
        let bytes = sig.to_bytes();
        let mut r = [0u8; 32];
        let mut s = [0u8; 32];
        r.copy_from_slice(&bytes[..32]);
        s.copy_from_slice(&bytes[32..]);
        let low = recover_signer(msg_hash, r, s, u8::from(rid)).expect("recover low-s");

        let s_scalar: k256::Scalar =
            Option::from(k256::Scalar::from_repr(k256::FieldBytes::from(s))).expect("s in range");
        let neg = (-s_scalar).to_bytes();
        let mut high_s = [0u8; 32];
        high_s.copy_from_slice(&neg);
        assert_ne!(
            high_s, s,
            "negation must yield the distinct high-s counterpart"
        );
        let flipped_parity = 1 - u8::from(rid);

        let high = recover_signer(msg_hash, r, high_s, flipped_parity)
            .expect("k256 must recover a high-s signature as-is");
        assert_eq!(
            high.address, low.address,
            "the high-s malleation recovers the same signer",
        );
    }

    #[test]
    fn rejects_invalid_y_parity() {
        let msg_hash = B256::from_slice(&[0; 32]);
        let err = recover_signer(msg_hash, [0; 32], [0; 32], 2).unwrap_err();
        assert!(
            matches!(err, RecoverError::YParity(2)),
            "expected RecoverError::YParity(2), got {err:?}",
        );
    }
}
