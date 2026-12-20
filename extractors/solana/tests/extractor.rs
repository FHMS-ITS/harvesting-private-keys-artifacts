use ed25519_dalek::{Signer, SigningKey};
use rand::rngs::OsRng;
use solana_extractor::submit_sink::{RecordingSink, SubmitSink};
use solana_message::{
    compiled_instruction::CompiledInstruction,
    legacy::Message,
    v0::{Message as MessageV0, MessageAddressTableLookup},
    MessageHeader, VersionedMessage,
};
use solana_pubkey::Pubkey;

fn test_metrics() -> solana_extractor::metrics::Metrics {
    solana_extractor::metrics::Metrics::new(&prometheus::Registry::new()).expect("register metrics")
}

fn process_slot(
    source: &str,
    slot: u64,
    raw_txs: &[Vec<u8>],
    sink: &RecordingSink,
    metrics: &solana_extractor::metrics::Metrics,
    max_sigs_per_key: Option<u64>,
    key_counter: &mut solana_extractor::sampling::PerKeyCounter,
) -> Result<u64, solana_extractor::ProcessSlotError> {
    let bundles = solana_extractor::extract_slot(
        source,
        slot,
        raw_txs,
        metrics,
        max_sigs_per_key,
        key_counter,
    )?;
    let count = solana_extractor::slot_signature_count(&bundles);
    sink.submit_slot(slot, &bundles)
        .expect("RecordingSink::default never rejects a submit");
    Ok(count)
}

fn build_signed_legacy_tx(signing_keys: &[SigningKey], readonly_unsigned: &[Pubkey]) -> Vec<u8> {
    let mut account_keys: Vec<Pubkey> = signing_keys
        .iter()
        .map(|k| Pubkey::new_from_array(k.verifying_key().to_bytes()))
        .collect();
    account_keys.extend(readonly_unsigned.iter().cloned());

    let message = Message {
        header: MessageHeader {
            num_required_signatures: signing_keys.len() as u8,
            num_readonly_signed_accounts: 0,
            num_readonly_unsigned_accounts: readonly_unsigned.len() as u8,
        },
        account_keys,
        recent_blockhash: solana_hash::Hash::new_from_array([9u8; 32]),
        instructions: vec![],
    };
    let message_bytes = bincode::serialize(&message).expect("serialize legacy message");

    let mut raw = Vec::new();
    raw.push(signing_keys.len() as u8);
    for key in signing_keys {
        let sig = key.sign(&message_bytes);
        raw.extend_from_slice(&sig.to_bytes());
    }
    raw.extend_from_slice(&message_bytes);
    raw
}

#[test]
fn tracer_single_signer_slot_becomes_one_bundle() {
    let signing_key = SigningKey::generate(&mut OsRng);
    let raw_tx = build_signed_legacy_tx(
        std::slice::from_ref(&signing_key),
        &[Pubkey::new_from_array([7u8; 32])],
    );

    let sink = RecordingSink::default();
    let metrics = test_metrics();
    let mut key_counter = solana_extractor::sampling::PerKeyCounter::default();
    process_slot(
        "solana",
        123,
        &[raw_tx],
        &sink,
        &metrics,
        None,
        &mut key_counter,
    )
    .expect("process_slot should accept a genuinely-signed transaction");

    assert_eq!(sink.calls().len(), 1, "exactly one submit_slot call");
    let recorded = sink.calls();
    let (slot, bundles) = &recorded[0];
    assert_eq!(*slot, 123);
    assert_eq!(bundles.len(), 1, "one signer -> one Bundle");

    let bundle = &bundles[0];
    assert_eq!(bundle.curve, 8, "CURVE_EDWARDS25519");
    assert_eq!(bundle.algo, 3, "ALGO_EDDSA");
    assert_eq!(bundle.source, "solana");
    assert_eq!(
        bundle.pubkey,
        signing_key.verifying_key().to_bytes().to_vec()
    );
    assert_eq!(bundle.signatures.len(), 1);
    assert_eq!(bundle.signatures[0].msg_hash.len(), 32);
    assert_eq!(bundle.signatures[0].r.len(), 32);
    assert_eq!(bundle.signatures[0].s.len(), 32);
}

#[test]
fn outer_tx_signer_metadata_always_includes_tx_sig_and_slot() {
    let signing_key = SigningKey::generate(&mut OsRng);
    let raw_tx = build_signed_legacy_tx(std::slice::from_ref(&signing_key), &[]);
    let expected_tx_sig_hex = hex::encode(&raw_tx[1..65]);

    let sink = RecordingSink::default();
    let metrics = test_metrics();
    let mut key_counter = solana_extractor::sampling::PerKeyCounter::default();
    process_slot(
        "solana",
        555,
        &[raw_tx],
        &sink,
        &metrics,
        None,
        &mut key_counter,
    )
    .expect("process_slot");

    let recorded = sink.calls();
    let (_, bundles) = &recorded[0];
    let metadata = &bundles[0].signatures[0].metadata;
    assert_eq!(
        metadata.get("t").map(String::as_str),
        Some(expected_tx_sig_hex.as_str())
    );
    assert_eq!(metadata.get("s").map(String::as_str), Some("555"));
    assert!(
        !metadata.contains_key("k"),
        "an ordinary outer-tx signer has no kind discriminator"
    );
}

#[test]
fn two_signers_in_one_tx_become_two_bundles() {
    let key_a = SigningKey::generate(&mut OsRng);
    let key_b = SigningKey::generate(&mut OsRng);
    let raw_tx = build_signed_legacy_tx(&[key_a.clone(), key_b.clone()], &[]);

    let sink = RecordingSink::default();
    let metrics = test_metrics();
    let mut key_counter = solana_extractor::sampling::PerKeyCounter::default();
    process_slot(
        "solana",
        456,
        &[raw_tx],
        &sink,
        &metrics,
        None,
        &mut key_counter,
    )
    .expect("process_slot");

    let recorded = sink.calls();
    let (_, bundles) = &recorded[0];
    assert_eq!(bundles.len(), 2, "two distinct signers -> two Bundles");

    let pubkeys: Vec<Vec<u8>> = bundles.iter().map(|b| b.pubkey.to_vec()).collect();
    assert!(pubkeys.contains(&key_a.verifying_key().to_bytes().to_vec()));
    assert!(pubkeys.contains(&key_b.verifying_key().to_bytes().to_vec()));
}

#[test]
fn wire_bytes_match_expected_byte_order() {
    let signing_key = SigningKey::generate(&mut OsRng);
    let raw_tx = build_signed_legacy_tx(std::slice::from_ref(&signing_key), &[]);

    let account_keys = vec![Pubkey::new_from_array(
        signing_key.verifying_key().to_bytes(),
    )];
    let message = Message {
        header: MessageHeader {
            num_required_signatures: 1,
            num_readonly_signed_accounts: 0,
            num_readonly_unsigned_accounts: 0,
        },
        account_keys,
        recent_blockhash: solana_hash::Hash::new_from_array([9u8; 32]),
        instructions: vec![],
    };
    let message_bytes = bincode::serialize(&message).unwrap();
    let sig = signing_key.sign(&message_bytes);
    let sig_bytes = sig.to_bytes();
    let expected_r_native: [u8; 32] = sig_bytes[..32].try_into().unwrap();
    let mut expected_s_be: [u8; 32] = sig_bytes[32..].try_into().unwrap();
    expected_s_be.reverse();

    let a_enc = signing_key.verifying_key().to_bytes();
    let mut hasher = <sha2::Sha512 as sha2::Digest>::new();
    sha2::Digest::update(&mut hasher, expected_r_native);
    sha2::Digest::update(&mut hasher, a_enc);
    sha2::Digest::update(&mut hasher, &message_bytes);
    let digest: [u8; 64] = sha2::Digest::finalize(hasher).into();
    let mut expected_e_be = curve25519_dalek::Scalar::from_bytes_mod_order_wide(&digest).to_bytes();
    expected_e_be.reverse();

    let nonce_digest: [u8; 64] = sha2::Digest::finalize(
        <sha2::Sha512 as sha2::Digest>::new_with_prefix(&message_bytes),
    )
    .into();
    let mut expected_nonce_hash_be =
        curve25519_dalek::Scalar::from_bytes_mod_order_wide(&nonce_digest).to_bytes();
    expected_nonce_hash_be.reverse();

    let sink = RecordingSink::default();
    let metrics = test_metrics();
    let mut key_counter = solana_extractor::sampling::PerKeyCounter::default();
    process_slot(
        "solana",
        789,
        &[raw_tx],
        &sink,
        &metrics,
        None,
        &mut key_counter,
    )
    .expect("process_slot");

    let recorded = sink.calls();
    let (_, bundles) = &recorded[0];
    let sig_out = &bundles[0].signatures[0];
    assert_eq!(
        sig_out.r.as_ref(),
        expected_r_native,
        "r stays native, unreversed"
    );
    assert_eq!(
        sig_out.s.as_ref(),
        expected_s_be,
        "s is reversed to big-endian"
    );
    assert_eq!(
        sig_out.msg_hash.as_ref(),
        expected_e_be,
        "msg_hash (challenge e) is reversed to big-endian"
    );
    assert_eq!(
        sig_out.eddsa_nonce_hash.as_ref(),
        expected_nonce_hash_be,
        "eddsa_nonce_hash (SHA512(M) mod L, the k=h candidate) is big-endian and hashes M alone"
    );
    assert_ne!(
        sig_out.eddsa_nonce_hash.as_ref(),
        sig_out.msg_hash.as_ref(),
        "the dropped-prefix nonce is not the challenge — R_enc/A_enc are not mixed in"
    );
    assert_eq!(
        bundles[0].pubkey.as_ref(),
        a_enc,
        "pubkey (A_enc) stays native, unreversed"
    );
}

fn build_signed_v0_tx(
    signing_key: &SigningKey,
    alt_lookup: MessageAddressTableLookup,
) -> (Vec<u8>, Vec<u8>) {
    let signer_pubkey = Pubkey::new_from_array(signing_key.verifying_key().to_bytes());
    let message = VersionedMessage::V0(MessageV0 {
        header: MessageHeader {
            num_required_signatures: 1,
            num_readonly_signed_accounts: 0,
            num_readonly_unsigned_accounts: 0,
        },
        account_keys: vec![signer_pubkey],
        recent_blockhash: solana_hash::Hash::new_from_array([9u8; 32]),
        instructions: vec![],
        address_table_lookups: vec![alt_lookup],
    });
    let message_bytes = message.serialize();
    let sig = signing_key.sign(&message_bytes);

    let mut raw = Vec::new();
    raw.push(1u8);
    raw.extend_from_slice(&sig.to_bytes());
    raw.extend_from_slice(&message_bytes);
    (raw, message_bytes)
}

#[test]
fn versioned_v0_message_resolves_signer_from_static_account_keys_only() {
    let signing_key = SigningKey::generate(&mut OsRng);
    let alt_lookup = MessageAddressTableLookup {
        account_key: Pubkey::new_from_array([42u8; 32]),
        writable_indexes: vec![0],
        readonly_indexes: vec![],
    };
    let (raw_tx, _) = build_signed_v0_tx(&signing_key, alt_lookup);

    let sink = RecordingSink::default();
    let metrics = test_metrics();
    let mut key_counter = solana_extractor::sampling::PerKeyCounter::default();
    process_slot(
        "solana",
        1,
        &[raw_tx],
        &sink,
        &metrics,
        None,
        &mut key_counter,
    )
    .expect("a genuinely-signed v0 transaction must be accepted");

    let recorded = sink.calls();
    let (_, bundles) = &recorded[0];
    assert_eq!(
        bundles.len(),
        1,
        "the ALT-loaded account must not become a second signer/bundle"
    );
    assert_eq!(
        bundles[0].pubkey.as_ref(),
        signing_key.verifying_key().to_bytes()
    );
}

#[test]
fn versioned_prefix_byte_is_load_bearing_for_verification() {
    let signing_key = SigningKey::generate(&mut OsRng);
    let alt_lookup = MessageAddressTableLookup {
        account_key: Pubkey::new_from_array([42u8; 32]),
        writable_indexes: vec![],
        readonly_indexes: vec![],
    };
    let (raw_tx, _) = build_signed_v0_tx(&signing_key, alt_lookup);

    let message_start = 1 + 64;
    let mut corrupted = raw_tx[..message_start].to_vec();
    corrupted.extend_from_slice(&raw_tx[message_start + 1..]);

    let sink = RecordingSink::default();
    let metrics = test_metrics();
    let mut key_counter = solana_extractor::sampling::PerKeyCounter::default();
    let err = process_slot(
        "solana",
        1,
        &[corrupted],
        &sink,
        &metrics,
        None,
        &mut key_counter,
    )
    .expect_err("dropping the version-prefix byte must not verify silently");
    assert!(
        matches!(
            err,
            solana_extractor::ProcessSlotError::VerifyMismatch { .. }
        ),
        "unexpected error variant: {err}"
    );
}

fn build_signed_legacy_tx_with_instructions(
    signing_key: &SigningKey,
    account_keys: Vec<Pubkey>,
    num_readonly_unsigned: u8,
    instructions: Vec<CompiledInstruction>,
) -> Vec<u8> {
    let message = Message {
        header: MessageHeader {
            num_required_signatures: 1,
            num_readonly_signed_accounts: 0,
            num_readonly_unsigned_accounts: num_readonly_unsigned,
        },
        account_keys,
        recent_blockhash: solana_hash::Hash::new_from_array([9u8; 32]),
        instructions,
    };
    let message_bytes = bincode::serialize(&message).expect("serialize legacy message");
    let sig = signing_key.sign(&message_bytes);

    let mut raw = Vec::new();
    raw.push(1u8);
    raw.extend_from_slice(&sig.to_bytes());
    raw.extend_from_slice(&message_bytes);
    raw
}

fn build_ed25519_precompile_instruction_data_same_instruction(
    signature: &[u8; 64],
    pubkey: &[u8; 32],
    message: &[u8],
) -> Vec<u8> {
    const CURRENT_INSTRUCTION: u16 = u16::MAX;
    const DATA_START: u16 = 2 + 14;
    let public_key_offset = DATA_START;
    let signature_offset = public_key_offset + 32;
    let message_data_offset = signature_offset + 64;

    let mut data = Vec::new();
    data.push(1u8);
    data.push(0u8);
    data.extend_from_slice(&signature_offset.to_le_bytes());
    data.extend_from_slice(&CURRENT_INSTRUCTION.to_le_bytes());
    data.extend_from_slice(&public_key_offset.to_le_bytes());
    data.extend_from_slice(&CURRENT_INSTRUCTION.to_le_bytes());
    data.extend_from_slice(&message_data_offset.to_le_bytes());
    data.extend_from_slice(&(message.len() as u16).to_le_bytes());
    data.extend_from_slice(&CURRENT_INSTRUCTION.to_le_bytes());

    data.extend_from_slice(pubkey);
    data.extend_from_slice(signature);
    data.extend_from_slice(message);
    data
}

#[test]
fn ed25519_precompile_same_instruction_resolution_is_extracted() {
    let outer_signer = SigningKey::generate(&mut OsRng);
    let precompile_signer = SigningKey::generate(&mut OsRng);
    let precompile_message = b"an arbitrary message signed off-chain";
    let precompile_sig = precompile_signer.sign(precompile_message);
    let precompile_pubkey = precompile_signer.verifying_key().to_bytes();

    let instruction_data = build_ed25519_precompile_instruction_data_same_instruction(
        &precompile_sig.to_bytes(),
        &precompile_pubkey,
        precompile_message,
    );

    let outer_signer_pubkey = Pubkey::new_from_array(outer_signer.verifying_key().to_bytes());
    let ed25519_program = solana_sdk_ids::ed25519_program::id();
    let account_keys = vec![outer_signer_pubkey, ed25519_program];
    let instructions = vec![CompiledInstruction {
        program_id_index: 1,
        accounts: vec![],
        data: instruction_data,
    }];
    let raw_tx =
        build_signed_legacy_tx_with_instructions(&outer_signer, account_keys, 1, instructions);

    let sink = RecordingSink::default();
    let metrics = test_metrics();
    let mut key_counter = solana_extractor::sampling::PerKeyCounter::default();
    process_slot(
        "solana",
        1,
        &[raw_tx],
        &sink,
        &metrics,
        None,
        &mut key_counter,
    )
    .expect("a valid precompile signature must be extracted, not rejected");

    let recorded = sink.calls();
    let (_, bundles) = &recorded[0];
    assert_eq!(
        bundles.len(),
        2,
        "outer signer + precompile signer -> two Bundles"
    );

    let precompile_bundle = bundles
        .iter()
        .find(|b| b.pubkey.as_ref() == precompile_pubkey)
        .expect("the precompile-declared pubkey must have its own Bundle");
    assert_eq!(precompile_bundle.signatures.len(), 1);
    let sig = &precompile_bundle.signatures[0];
    assert_eq!(sig.metadata.get("k").map(String::as_str), Some("p"));
    assert_eq!(sig.metadata.get("i").map(String::as_str), Some("0"));
    assert_eq!(
        sig.metadata.get("s").map(String::as_str),
        Some("1"),
        "precompile entries get the always-present slot metadata too"
    );
    assert!(
        sig.metadata.contains_key("t"),
        "precompile entries get the always-present tx-sig metadata too"
    );
}

#[test]
fn ed25519_precompile_failed_verify_is_dropped_not_fatal() {
    let outer_signer = SigningKey::generate(&mut OsRng);
    let precompile_signer = SigningKey::generate(&mut OsRng);
    let precompile_message = b"a message whose signature gets corrupted";
    let mut corrupted_sig = precompile_signer.sign(precompile_message).to_bytes();
    corrupted_sig[63] ^= 0xFF;
    let precompile_pubkey = precompile_signer.verifying_key().to_bytes();

    let instruction_data = build_ed25519_precompile_instruction_data_same_instruction(
        &corrupted_sig,
        &precompile_pubkey,
        precompile_message,
    );

    let outer_signer_pubkey = Pubkey::new_from_array(outer_signer.verifying_key().to_bytes());
    let ed25519_program = solana_sdk_ids::ed25519_program::id();
    let account_keys = vec![outer_signer_pubkey, ed25519_program];
    let instructions = vec![CompiledInstruction {
        program_id_index: 1,
        accounts: vec![],
        data: instruction_data,
    }];
    let raw_tx =
        build_signed_legacy_tx_with_instructions(&outer_signer, account_keys, 1, instructions);

    let sink = RecordingSink::default();
    let metrics = test_metrics();
    let mut key_counter = solana_extractor::sampling::PerKeyCounter::default();
    process_slot(
        "solana",
        1,
        &[raw_tx],
        &sink,
        &metrics,
        None,
        &mut key_counter,
    )
    .expect("a corrupted precompile signature must not halt the slot");

    let recorded = sink.calls();
    let (_, bundles) = &recorded[0];
    assert_eq!(
        bundles.len(),
        1,
        "only the outer signer -> one Bundle; the corrupted precompile entry is dropped"
    );
    assert_eq!(
        metrics.precompile_verify_failed_total.get(),
        1,
        "the drop must be counted"
    );
}

fn build_ed25519_precompile_instruction_data_cross_instruction(
    signature: &[u8; 64],
    pubkey: &[u8; 32],
    message_len: u16,
    message_instruction_index: u16,
    message_data_offset: u16,
) -> Vec<u8> {
    const CURRENT_INSTRUCTION: u16 = u16::MAX;
    const DATA_START: u16 = 2 + 14;
    let public_key_offset = DATA_START;
    let signature_offset = public_key_offset + 32;

    let mut data = Vec::new();
    data.push(1u8);
    data.push(0u8);
    data.extend_from_slice(&signature_offset.to_le_bytes());
    data.extend_from_slice(&CURRENT_INSTRUCTION.to_le_bytes());
    data.extend_from_slice(&public_key_offset.to_le_bytes());
    data.extend_from_slice(&CURRENT_INSTRUCTION.to_le_bytes());
    data.extend_from_slice(&message_data_offset.to_le_bytes());
    data.extend_from_slice(&message_len.to_le_bytes());
    data.extend_from_slice(&message_instruction_index.to_le_bytes());

    data.extend_from_slice(pubkey);
    data.extend_from_slice(signature);
    data
}

#[test]
fn ed25519_precompile_cross_instruction_resolution_is_extracted() {
    let outer_signer = SigningKey::generate(&mut OsRng);
    let precompile_signer = SigningKey::generate(&mut OsRng);
    let precompile_message = b"message living in a separate instruction";
    let precompile_sig = precompile_signer.sign(precompile_message);
    let precompile_pubkey = precompile_signer.verifying_key().to_bytes();

    let message_carrier_instruction = CompiledInstruction {
        program_id_index: 2,
        accounts: vec![],
        data: precompile_message.to_vec(),
    };

    let precompile_instruction_data = build_ed25519_precompile_instruction_data_cross_instruction(
        &precompile_sig.to_bytes(),
        &precompile_pubkey,
        precompile_message.len() as u16,
        0,
        0,
    );
    let precompile_instruction = CompiledInstruction {
        program_id_index: 1,
        accounts: vec![],
        data: precompile_instruction_data,
    };

    let outer_signer_pubkey = Pubkey::new_from_array(outer_signer.verifying_key().to_bytes());
    let ed25519_program = solana_sdk_ids::ed25519_program::id();
    let placeholder_program = Pubkey::new_from_array([9u8; 32]);
    let account_keys = vec![outer_signer_pubkey, ed25519_program, placeholder_program];
    let instructions = vec![message_carrier_instruction, precompile_instruction];
    let raw_tx =
        build_signed_legacy_tx_with_instructions(&outer_signer, account_keys, 2, instructions);

    let sink = RecordingSink::default();
    let metrics = test_metrics();
    let mut key_counter = solana_extractor::sampling::PerKeyCounter::default();
    process_slot(
        "solana",
        1,
        &[raw_tx],
        &sink,
        &metrics,
        None,
        &mut key_counter,
    )
    .expect(
        "a precompile signature whose message lives in a different instruction must be extracted",
    );

    let recorded = sink.calls();
    let (_, bundles) = &recorded[0];
    let precompile_bundle = bundles
        .iter()
        .find(|b| b.pubkey.as_ref() == precompile_pubkey)
        .expect("the precompile-declared pubkey must have its own Bundle");
    assert_eq!(precompile_bundle.signatures.len(), 1);
    assert_eq!(
        precompile_bundle.signatures[0]
            .metadata
            .get("i")
            .map(String::as_str),
        Some("1"),
        "instruction index metadata names the precompile instruction itself (index 1), \
         not the message-carrier instruction (index 0)"
    );
}

#[test]
fn vote_transaction_is_extracted_like_any_other_tx() {
    let signing_key = SigningKey::generate(&mut OsRng);
    let vote_program = solana_sdk_ids::vote::id();
    let signer_pubkey = Pubkey::new_from_array(signing_key.verifying_key().to_bytes());

    let message = Message {
        header: MessageHeader {
            num_required_signatures: 1,
            num_readonly_signed_accounts: 0,
            num_readonly_unsigned_accounts: 1,
        },
        account_keys: vec![signer_pubkey, vote_program],
        recent_blockhash: solana_hash::Hash::new_from_array([9u8; 32]),
        instructions: vec![CompiledInstruction {
            program_id_index: 1,
            accounts: vec![0],
            data: vec![],
        }],
    };
    let message_bytes = bincode::serialize(&message).expect("serialize legacy message");
    let sig = signing_key.sign(&message_bytes);

    let mut raw = Vec::new();
    raw.push(1u8);
    raw.extend_from_slice(&sig.to_bytes());
    raw.extend_from_slice(&message_bytes);

    let sink = RecordingSink::default();
    let metrics = test_metrics();
    let mut key_counter = solana_extractor::sampling::PerKeyCounter::default();
    process_slot("solana", 1, &[raw], &sink, &metrics, None, &mut key_counter)
        .expect("a vote transaction must be extracted like any other transaction");

    let recorded = sink.calls();
    let (_, bundles) = &recorded[0];
    assert_eq!(bundles.len(), 1, "one signer -> one Bundle, vote or not");
    assert_eq!(
        bundles[0].pubkey.as_ref(),
        signing_key.verifying_key().to_bytes()
    );
    assert_eq!(
        bundles[0].signatures[0]
            .metadata
            .get("k")
            .map(String::as_str),
        Some("v"),
        "a vote-tx signer is tagged k=\"v\""
    );
}

#[test]
fn truncated_signature_bytes_are_rejected() {
    let signing_key = SigningKey::generate(&mut OsRng);
    let mut raw_tx = build_signed_legacy_tx(std::slice::from_ref(&signing_key), &[]);
    raw_tx.truncate(10);

    let sink = RecordingSink::default();
    let metrics = test_metrics();
    let mut key_counter = solana_extractor::sampling::PerKeyCounter::default();
    let err = process_slot(
        "solana",
        1,
        &[raw_tx],
        &sink,
        &metrics,
        None,
        &mut key_counter,
    )
    .expect_err("truncated signature block must be rejected, not panic");
    assert!(err.to_string().contains("truncated"));
}

#[test]
fn malformed_short_vec_prefix_is_rejected() {
    let sink = RecordingSink::default();
    let metrics = test_metrics();
    let mut key_counter = solana_extractor::sampling::PerKeyCounter::default();
    let err = process_slot(
        "solana",
        1,
        &[Vec::new()],
        &sink,
        &metrics,
        None,
        &mut key_counter,
    )
    .expect_err("an empty transaction has no short-vec prefix to decode");
    assert!(err.to_string().contains("short-vec"));
}

#[test]
fn signer_count_exceeding_available_accounts_is_rejected() {
    let signing_key = SigningKey::generate(&mut OsRng);
    let message = Message {
        header: MessageHeader {
            num_required_signatures: 2,
            num_readonly_signed_accounts: 0,
            num_readonly_unsigned_accounts: 0,
        },
        account_keys: vec![Pubkey::new_from_array(
            signing_key.verifying_key().to_bytes(),
        )],
        recent_blockhash: solana_hash::Hash::new_from_array([9u8; 32]),
        instructions: vec![],
    };
    let message_bytes = bincode::serialize(&message).unwrap();
    let sig = signing_key.sign(&message_bytes);

    let mut raw = vec![1u8];
    raw.extend_from_slice(&sig.to_bytes());
    raw.extend_from_slice(&message_bytes);

    let sink = RecordingSink::default();
    let metrics = test_metrics();
    let mut key_counter = solana_extractor::sampling::PerKeyCounter::default();
    let err = process_slot("solana", 1, &[raw], &sink, &metrics, None, &mut key_counter)
        .expect_err("signer count exceeding available signatures/account keys must be rejected");
    assert!(err.to_string().contains("required signer"));
}

#[test]
fn zero_signatures_present_is_rejected() {
    let message = Message {
        header: MessageHeader {
            num_required_signatures: 0,
            num_readonly_signed_accounts: 0,
            num_readonly_unsigned_accounts: 0,
        },
        account_keys: vec![],
        recent_blockhash: solana_hash::Hash::new_from_array([9u8; 32]),
        instructions: vec![],
    };
    let message_bytes = bincode::serialize(&message).unwrap();

    let mut raw = vec![0u8];
    raw.extend_from_slice(&message_bytes);

    let sink = RecordingSink::default();
    let metrics = test_metrics();
    let mut key_counter = solana_extractor::sampling::PerKeyCounter::default();
    let err = process_slot("solana", 1, &[raw], &sink, &metrics, None, &mut key_counter)
        .expect_err("a transaction with zero signatures must be rejected, not indexed into");
    assert!(matches!(
        err,
        solana_extractor::ProcessSlotError::NoSignatures { .. }
    ));
}

#[test]
fn verify_mismatch_halts_the_slot() {
    let signing_key = SigningKey::generate(&mut OsRng);
    let mut raw_tx = build_signed_legacy_tx(std::slice::from_ref(&signing_key), &[]);

    let recent_blockhash_start = 1 + 64 + 3 + 1 + 32;
    raw_tx[recent_blockhash_start + 4] ^= 0xFF;

    let sink = RecordingSink::default();
    let metrics = test_metrics();
    let mut key_counter = solana_extractor::sampling::PerKeyCounter::default();
    let err = process_slot(
        "solana",
        1,
        &[raw_tx],
        &sink,
        &metrics,
        None,
        &mut key_counter,
    )
    .expect_err("a tampered message must fail verification, not be silently accepted");
    assert!(err.to_string().contains("does not verify"));
    assert_eq!(sink.calls().len(), 0, "no partial submit on a halted slot");
}

#[test]
fn max_sigs_per_key_caps_a_single_pubkeys_signatures_across_slots() {
    let heavy_signer = SigningKey::generate(&mut OsRng);
    let light_signer = SigningKey::generate(&mut OsRng);
    let heavy_raw_tx = build_signed_legacy_tx(std::slice::from_ref(&heavy_signer), &[]);
    let light_raw_tx = build_signed_legacy_tx(std::slice::from_ref(&light_signer), &[]);

    let sink = RecordingSink::default();
    let metrics = test_metrics();
    let mut key_counter = solana_extractor::sampling::PerKeyCounter::default();

    for slot in 0..5u64 {
        let raw_txs = if slot < 2 {
            vec![heavy_raw_tx.clone(), light_raw_tx.clone()]
        } else {
            vec![heavy_raw_tx.clone()]
        };
        process_slot(
            "solana",
            slot,
            &raw_txs,
            &sink,
            &metrics,
            Some(3),
            &mut key_counter,
        )
        .expect("process_slot");
    }

    let heavy_pubkey = heavy_signer.verifying_key().to_bytes();
    let light_pubkey = light_signer.verifying_key().to_bytes();
    let sig_count_for = |pubkey: [u8; 32]| -> usize {
        sink.calls()
            .iter()
            .flat_map(|(_, bundles)| bundles)
            .filter(|b| b.pubkey.as_ref() == pubkey)
            .map(|b| b.signatures.len())
            .sum()
    };

    assert_eq!(
        sig_count_for(heavy_pubkey),
        3,
        "heavy signer capped at max_sigs_per_key across its 5 attempts"
    );
    assert_eq!(
        sig_count_for(light_pubkey),
        2,
        "light signer's own 2 attempts are unaffected by heavy's cap"
    );
}

#[test]
fn max_sigs_per_key_counter_resets_on_restart() {
    let signer = SigningKey::generate(&mut OsRng);
    let raw_tx = build_signed_legacy_tx(std::slice::from_ref(&signer), &[]);
    let metrics = test_metrics();

    let sink = RecordingSink::default();
    let mut key_counter = solana_extractor::sampling::PerKeyCounter::default();
    for slot in 0..3u64 {
        process_slot(
            "solana",
            slot,
            std::slice::from_ref(&raw_tx),
            &sink,
            &metrics,
            Some(3),
            &mut key_counter,
        )
        .expect("process_slot");
    }
    let first_instance_count: usize = sink
        .calls()
        .iter()
        .flat_map(|(_, bundles)| bundles)
        .map(|b| b.signatures.len())
        .sum();
    assert_eq!(
        first_instance_count, 3,
        "cap reached against the first instance"
    );

    let sink_after_restart = RecordingSink::default();
    let mut restarted_counter = solana_extractor::sampling::PerKeyCounter::default();
    process_slot(
        "solana",
        100,
        &[raw_tx],
        &sink_after_restart,
        &metrics,
        Some(3),
        &mut restarted_counter,
    )
    .expect("process_slot");
    let after_restart_count: usize = sink_after_restart
        .calls()
        .iter()
        .flat_map(|(_, bundles)| bundles)
        .map(|b| b.signatures.len())
        .sum();
    assert_eq!(
        after_restart_count, 1,
        "a fresh counter has no memory of the prior instance's cap usage"
    );
}

#[test]
fn process_slot_returns_the_submitted_signature_count() {
    let a = SigningKey::generate(&mut OsRng);
    let b = SigningKey::generate(&mut OsRng);
    let c = SigningKey::generate(&mut OsRng);
    let two_signer_tx = build_signed_legacy_tx(&[a, b], &[]);
    let one_signer_tx = build_signed_legacy_tx(std::slice::from_ref(&c), &[]);

    let sink = RecordingSink::default();
    let metrics = test_metrics();
    let mut key_counter = solana_extractor::sampling::PerKeyCounter::default();

    let submitted = process_slot(
        "solana",
        7,
        &[two_signer_tx, one_signer_tx],
        &sink,
        &metrics,
        None,
        &mut key_counter,
    )
    .expect("process_slot");

    assert_eq!(
        submitted, 3,
        "2 signers + 1 signer = 3 signatures submitted, not 2 transactions"
    );
}

#[test]
fn process_slot_count_excludes_capped_away_signatures() {
    let signer = SigningKey::generate(&mut OsRng);
    let raw_tx = build_signed_legacy_tx(std::slice::from_ref(&signer), &[]);

    let sink = RecordingSink::default();
    let metrics = test_metrics();
    let mut key_counter = solana_extractor::sampling::PerKeyCounter::default();

    let first = process_slot(
        "solana",
        1,
        std::slice::from_ref(&raw_tx),
        &sink,
        &metrics,
        Some(1),
        &mut key_counter,
    )
    .expect("process_slot");
    assert_eq!(
        first, 1,
        "the one allowed signature is submitted and counted"
    );

    let second = process_slot(
        "solana",
        2,
        &[raw_tx],
        &sink,
        &metrics,
        Some(1),
        &mut key_counter,
    )
    .expect("process_slot");
    assert_eq!(
        second, 0,
        "the key is capped out: nothing submitted, so nothing counted"
    );
}
