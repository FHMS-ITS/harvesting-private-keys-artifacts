use alloy_consensus::{SignableTransaction, TxEip1559, TxEnvelope, TxLegacy};
use alloy_primitives::{Address, Bytes, PrimitiveSignature, B256, U256};
use ethereum_extractor::{classify, recover, verify};
use k256::ecdsa::{signature::hazmat::PrehashSigner, RecoveryId, Signature, SigningKey};
use sha3::{Digest, Keccak256};

fn test_signing_key(seed: u64) -> SigningKey {
    use sha2::Digest as Sha2Digest;
    let mut attempt = seed;
    loop {
        let hash = sha2::Sha256::digest(attempt.to_be_bytes());
        let bytes: &[u8; 32] = hash.as_ref();
        if let Ok(sk) = SigningKey::from_bytes(bytes.into()) {
            return sk;
        }
        attempt = attempt.wrapping_add(1);
    }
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

fn to_alloy_sig(sig: Signature, rid: RecoveryId) -> PrimitiveSignature {
    PrimitiveSignature::from_scalars_and_parity(
        B256::from_slice(&sig.r().to_bytes()),
        B256::from_slice(&sig.s().to_bytes()),
        u8::from(rid) == 1,
    )
}

#[test]
fn eip1559_tx_recovers_and_verifies_against_signer_address() {
    let sk = test_signing_key(55_001);
    let expected_from = expected_address(&sk);

    let tx = TxEip1559 {
        chain_id: 1,
        nonce: 7,
        gas_limit: 21_000,
        max_fee_per_gas: 2_000_000_000,
        max_priority_fee_per_gas: 1_000_000_000,
        to: alloy_primitives::TxKind::Call(Address::repeat_byte(0x99)),
        value: U256::from(42u64),
        access_list: Default::default(),
        input: Bytes::default(),
    };
    let sighash = tx.signature_hash();
    let (sig, rid): (Signature, RecoveryId) =
        sk.sign_prehash(sighash.as_slice()).expect("sign prehash");
    let signed = tx.into_signed(to_alloy_sig(sig, rid));
    let env: TxEnvelope = signed.into();

    let classified = classify::classify_envelope(&env).expect("classify");
    let recovered = recover::recover_signer(
        classified.msg_hash,
        classified.r,
        classified.s,
        classified.y_parity,
    )
    .expect("recover");
    verify::verify_from(recovered.address, expected_from).expect("verify");
    assert_eq!(recovered.address, expected_from);
    assert_eq!(classified.tx_type, 2);
}

#[test]
fn legacy_tx_with_eip155_chain_id_recovers_and_verifies() {
    let sk = test_signing_key(77_001);
    let expected_from = expected_address(&sk);

    let tx = TxLegacy {
        chain_id: Some(1),
        nonce: 11,
        gas_price: 1_500_000_000,
        gas_limit: 21_000,
        to: alloy_primitives::TxKind::Call(Address::repeat_byte(0x88)),
        value: U256::from(7u64),
        input: Bytes::default(),
    };
    let sighash = tx.signature_hash();
    let (sig, rid): (Signature, RecoveryId) =
        sk.sign_prehash(sighash.as_slice()).expect("sign prehash");
    let signed = tx.into_signed(to_alloy_sig(sig, rid));
    let env: TxEnvelope = signed.into();

    let classified = classify::classify_envelope(&env).expect("classify");
    let recovered = recover::recover_signer(
        classified.msg_hash,
        classified.r,
        classified.s,
        classified.y_parity,
    )
    .expect("recover");
    verify::verify_from(recovered.address, expected_from).expect("verify");
    assert_eq!(classified.tx_type, 0);
}

#[test]
fn verify_rejects_wrong_from() {
    let sk = test_signing_key(0xAA_001);
    let actual_from = expected_address(&sk);
    let wrong_from = Address::repeat_byte(0x11);
    assert_ne!(actual_from, wrong_from);

    let tx = TxEip1559 {
        chain_id: 1,
        nonce: 0,
        gas_limit: 21_000,
        max_fee_per_gas: 1,
        max_priority_fee_per_gas: 1,
        to: alloy_primitives::TxKind::Call(Address::repeat_byte(0x00)),
        value: U256::ZERO,
        access_list: Default::default(),
        input: Bytes::default(),
    };
    let sighash = tx.signature_hash();
    let (sig, rid): (Signature, RecoveryId) =
        sk.sign_prehash(sighash.as_slice()).expect("sign prehash");
    let signed = tx.into_signed(to_alloy_sig(sig, rid));
    let env: TxEnvelope = signed.into();

    let classified = classify::classify_envelope(&env).expect("classify");
    let recovered = recover::recover_signer(
        classified.msg_hash,
        classified.r,
        classified.s,
        classified.y_parity,
    )
    .expect("recover");
    verify::verify_from(recovered.address, wrong_from).expect_err("a wrong from must error");
}
