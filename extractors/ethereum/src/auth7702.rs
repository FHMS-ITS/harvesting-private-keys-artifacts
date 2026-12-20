use alloy_eips::eip7702::SignedAuthorization;
use alloy_primitives::B256;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum AuthError {
    #[error("y_parity {0} is not a recovery id (0/1) or legacy v (27/28)")]
    BadParity(u8),
    #[error("auth has no signature (r == s == 0)")]
    NoSignature,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClassifiedAuth {
    pub msg_hash: B256,
    pub r: [u8; 32],
    pub s: [u8; 32],
    pub y_parity: u8,
    pub chain_id: u64,
    pub auth_index: u32,
}

pub fn classify_authorization(
    signed: &SignedAuthorization,
    auth_index: u32,
) -> Result<ClassifiedAuth, AuthError> {
    let r = signed.r();
    let s = signed.s();
    let r_bytes: [u8; 32] = r.to_be_bytes();
    let s_bytes: [u8; 32] = s.to_be_bytes();
    if r_bytes == [0u8; 32] && s_bytes == [0u8; 32] {
        return Err(AuthError::NoSignature);
    }
    let y_parity = match signed.y_parity() {
        parity @ (0 | 1) => parity,
        27 => 0,
        28 => 1,
        other => return Err(AuthError::BadParity(other)),
    };
    Ok(ClassifiedAuth {
        msg_hash: signed.signature_hash(),
        r: r_bytes,
        s: s_bytes,
        y_parity,
        chain_id: signed.chain_id(),
        auth_index,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::recover::recover_signer;
    use alloy_eips::eip7702::Authorization;
    use alloy_primitives::{Address, PrimitiveSignature, U256};
    use k256::ecdsa::{signature::hazmat::PrehashSigner, RecoveryId, Signature, SigningKey};
    use sha3::{Digest, Keccak256};

    #[test]
    fn normalizes_legacy_v28_parity_to_one() {
        let auth = Authorization {
            chain_id: 1,
            address: Address::repeat_byte(0xAA),
            nonce: 0,
        };
        let signed =
            SignedAuthorization::new_unchecked(auth, 28, U256::from(1u64), U256::from(2u64));
        let classified =
            classify_authorization(&signed, 0).expect("legacy v=28 must normalise, not error");
        assert_eq!(classified.y_parity, 1, "28 = 27 + recid(1) → y_parity 1");
    }

    #[test]
    fn normalizes_legacy_v27_parity_to_zero() {
        let auth = Authorization {
            chain_id: 1,
            address: Address::repeat_byte(0xAA),
            nonce: 0,
        };
        let signed =
            SignedAuthorization::new_unchecked(auth, 27, U256::from(3u64), U256::from(4u64));
        let classified = classify_authorization(&signed, 0).expect("legacy v=27 must normalise");
        assert_eq!(classified.y_parity, 0, "27 = 27 + recid(0) → y_parity 0");
    }

    #[test]
    fn rejects_unnormalizable_parity_as_skippable() {
        let auth = Authorization {
            chain_id: 1,
            address: Address::repeat_byte(0xAA),
            nonce: 0,
        };
        let signed =
            SignedAuthorization::new_unchecked(auth, 5, U256::from(1u64), U256::from(2u64));
        let err = classify_authorization(&signed, 0).expect_err("parity 5 is malformed");
        assert!(
            matches!(err, AuthError::BadParity(5)),
            "expected BadParity(5), got {err:?}",
        );
    }

    #[test]
    fn legacy_v_encoded_signature_recovers_the_true_signer() {
        let sk = SigningKey::from_bytes(&[0x7Au8; 32].into()).expect("scalar");
        let expected = expected_address(&sk);
        let auth = Authorization {
            chain_id: 1,
            address: Address::repeat_byte(0xCC),
            nonce: 42,
        };
        let digest = auth.signature_hash();
        let (sig, rid): (Signature, RecoveryId) = sk.sign_prehash(digest.as_slice()).expect("sign");
        let legacy_v = 27 + u8::from(rid);
        let signed = SignedAuthorization::new_unchecked(
            auth,
            legacy_v,
            U256::from_be_slice(&sig.r().to_bytes()),
            U256::from_be_slice(&sig.s().to_bytes()),
        );
        let classified = classify_authorization(&signed, 0).expect("classify legacy-v auth");
        let recovered = recover_signer(
            classified.msg_hash,
            classified.r,
            classified.s,
            classified.y_parity,
        )
        .expect("recover");
        assert_eq!(
            recovered.address, expected,
            "reduced legacy-v recid must recover the true signer",
        );
    }

    fn expected_address(sk: &SigningKey) -> Address {
        let uncompressed = sk.verifying_key().to_encoded_point(false);
        let mut h = Keccak256::new();
        h.update(&uncompressed.as_bytes()[1..]);
        let digest = h.finalize();
        let mut addr = [0u8; 20];
        addr.copy_from_slice(&digest[12..]);
        Address::from(addr)
    }

    fn to_alloy(sig: Signature, rid: RecoveryId) -> PrimitiveSignature {
        PrimitiveSignature::from_scalars_and_parity(
            B256::from_slice(&sig.r().to_bytes()),
            B256::from_slice(&sig.s().to_bytes()),
            u8::from(rid) == 1,
        )
    }

    #[test]
    fn classify_then_recover_round_trips_signer_address() {
        let sk_bytes = [0x99u8; 32];
        let sk = SigningKey::from_bytes(&sk_bytes.into()).expect("scalar");
        let expected = expected_address(&sk);

        let auth = Authorization {
            chain_id: 1,
            address: Address::repeat_byte(0xAA),
            nonce: 0,
        };
        let digest = auth.signature_hash();
        let (sig, rid): (Signature, RecoveryId) = sk.sign_prehash(digest.as_slice()).expect("sign");
        let signed = auth.into_signed(to_alloy(sig, rid));

        let classified = classify_authorization(&signed, 0).expect("classify");
        assert_eq!(classified.auth_index, 0);
        assert_eq!(classified.chain_id, 1);
        assert_eq!(classified.msg_hash, digest);

        let recovered = recover_signer(
            classified.msg_hash,
            classified.r,
            classified.s,
            classified.y_parity,
        )
        .expect("recover");
        assert_eq!(recovered.address, expected);
    }

    #[test]
    fn classify_records_chain_id_zero_as_replayable_marker() {
        let sk_bytes = [0xBBu8; 32];
        let sk = SigningKey::from_bytes(&sk_bytes.into()).expect("scalar");

        let auth = Authorization {
            chain_id: 0,
            address: Address::repeat_byte(0xCC),
            nonce: 7,
        };
        let digest = auth.signature_hash();
        let (sig, rid): (Signature, RecoveryId) = sk.sign_prehash(digest.as_slice()).expect("sign");
        let signed = auth.into_signed(to_alloy(sig, rid));

        let classified = classify_authorization(&signed, 3).expect("classify");
        assert_eq!(classified.chain_id, 0, "chain_id=0 preserved literally");
        assert_eq!(
            classified.auth_index, 3,
            "index propagated for metadata 'a'"
        );
    }
}
