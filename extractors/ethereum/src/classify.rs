use alloy_consensus::{SignableTransaction, TxEnvelope};
use alloy_primitives::B256;
use thiserror::Error;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClassifiedSig {
    pub msg_hash: B256,
    pub r: [u8; 32],
    pub s: [u8; 32],
    pub y_parity: u8,
    pub tx_hash: B256,
    pub tx_type: u8,
}

#[derive(Debug, Error)]
pub enum ClassifyError {
    #[error("tx has no signature (r == s == 0)")]
    NoSignature,
    #[error("unsupported tx envelope variant — extractor needs an arm for this EIP")]
    UnsupportedEnvelope,
}

pub fn classify_envelope(env: &TxEnvelope) -> Result<ClassifiedSig, ClassifyError> {
    let (msg_hash, sig, tx_hash, tx_type) = match env {
        TxEnvelope::Legacy(s) => (s.tx().signature_hash(), s.signature(), *s.hash(), 0u8),
        TxEnvelope::Eip2930(s) => (s.tx().signature_hash(), s.signature(), *s.hash(), 1u8),
        TxEnvelope::Eip1559(s) => (s.tx().signature_hash(), s.signature(), *s.hash(), 2u8),
        TxEnvelope::Eip4844(s) => (s.tx().signature_hash(), s.signature(), *s.hash(), 3u8),
        TxEnvelope::Eip7702(s) => (s.tx().signature_hash(), s.signature(), *s.hash(), 4u8),
        _ => return Err(ClassifyError::UnsupportedEnvelope),
    };

    let r_bytes: [u8; 32] = sig.r().to_be_bytes();
    let s_bytes: [u8; 32] = sig.s().to_be_bytes();
    if r_bytes == [0u8; 32] && s_bytes == [0u8; 32] {
        return Err(ClassifyError::NoSignature);
    }

    Ok(ClassifiedSig {
        msg_hash,
        r: r_bytes,
        s: s_bytes,
        y_parity: u8::from(sig.v()),
        tx_hash,
        tx_type,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloy_consensus::{SignableTransaction, TxEip1559, TxLegacy};
    use alloy_primitives::{Address, Bytes, U256};
    use k256::ecdsa::{signature::hazmat::PrehashSigner, RecoveryId, Signature, SigningKey};

    fn to_alloy(sig: Signature, rid: RecoveryId) -> alloy_primitives::PrimitiveSignature {
        alloy_primitives::PrimitiveSignature::from_scalars_and_parity(
            B256::from_slice(&sig.r().to_bytes()),
            B256::from_slice(&sig.s().to_bytes()),
            u8::from(rid) == 1,
        )
    }

    #[test]
    fn classifies_eip1559_tx() {
        let sk_bytes = [0x33u8; 32];
        let sk = SigningKey::from_bytes(&sk_bytes.into()).expect("scalar");
        let tx = TxEip1559 {
            chain_id: 1,
            nonce: 0,
            gas_limit: 21_000,
            max_fee_per_gas: 1_000_000_000,
            max_priority_fee_per_gas: 1_000_000_000,
            to: alloy_primitives::TxKind::Call(Address::repeat_byte(0x42)),
            value: U256::from(1u64),
            access_list: Default::default(),
            input: Bytes::default(),
        };
        let sighash = tx.signature_hash();
        let (sig, rid): (Signature, RecoveryId) =
            sk.sign_prehash(sighash.as_slice()).expect("sign");
        let signed = tx.into_signed(to_alloy(sig, rid));
        let env: TxEnvelope = signed.into();

        let got = classify_envelope(&env).expect("classify");
        assert_eq!(got.tx_type, 2, "EIP-1559 → tx_type = 2");
        assert_eq!(got.msg_hash, sighash);
        let bytes = sig.to_bytes();
        assert_eq!(&got.r, <&[u8; 32]>::try_from(&bytes[..32]).unwrap());
        assert_eq!(&got.s, <&[u8; 32]>::try_from(&bytes[32..]).unwrap());
        assert_eq!(got.y_parity, u8::from(rid));
    }

    #[test]
    fn classifies_legacy_tx() {
        let sk_bytes = [0x44u8; 32];
        let sk = SigningKey::from_bytes(&sk_bytes.into()).expect("scalar");
        let tx = TxLegacy {
            chain_id: Some(1),
            nonce: 5,
            gas_price: 1_000_000_000,
            gas_limit: 21_000,
            to: alloy_primitives::TxKind::Call(Address::repeat_byte(0x42)),
            value: U256::from(1u64),
            input: Bytes::default(),
        };
        let sighash = tx.signature_hash();
        let (sig, rid): (Signature, RecoveryId) =
            sk.sign_prehash(sighash.as_slice()).expect("sign");
        let signed = tx.into_signed(to_alloy(sig, rid));
        let env: TxEnvelope = signed.into();

        let got = classify_envelope(&env).expect("classify");
        assert_eq!(got.tx_type, 0, "legacy → tx_type = 0");
        assert_eq!(got.msg_hash, sighash);
    }
}
