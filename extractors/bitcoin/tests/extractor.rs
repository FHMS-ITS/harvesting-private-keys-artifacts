use bitcoin::absolute::LockTime;
use bitcoin::block::{Header as BlockHeader, Version as BlockVersion};
use bitcoin::hashes::Hash;
use bitcoin::script::Builder;
use bitcoin::secp256k1::{Message, Secp256k1, SecretKey};
use bitcoin::sighash::{EcdsaSighashType, SighashCache};
use bitcoin::transaction::Version as TxVersion;
use bitcoin::{
    Amount, Block, BlockHash, CompactTarget, OutPoint, ScriptBuf, Sequence, Transaction, TxIn,
    TxMerkleNode, TxOut, Witness,
};

use rand::{RngCore, SeedableRng};
use rand_chacha::ChaCha20Rng;

fn test_secret_key(seed: u64) -> SecretKey {
    let mut rng = ChaCha20Rng::seed_from_u64(seed);
    let mut bytes = [0u8; 32];
    loop {
        rng.fill_bytes(&mut bytes);
        if let Ok(sk) = SecretKey::from_slice(&bytes) {
            return sk;
        }
    }
}

use std::time::Duration;

use bitcoin::key::{Keypair, TapTweak, TweakedPublicKey};
use bitcoin::opcodes::all::OP_CHECKSIG;
use bitcoin::sighash::{Annex, Prevouts, TapSighashType};
use bitcoin::taproot::{LeafVersion, Signature as TaprootSignature, TapLeafHash, TaprootBuilder};
use bitcoin::XOnlyPublicKey;

use bitcoin_sig_extract::chain::{ChainParams, Source};
use bitcoin_sig_extract::classify::SigAlgo;
use bitcoin_sig_extract::forkid::forkid_sighash;
use bitcoin_sig_extract::orchestrator::extract_block;
use bitcoin_sig_extract::orphan_sink::OrphanSink;
use bitcoin_sig_extract::submit_sink::{RecordingSink, SubmitOutcome, SubmitSink};
use bitcoin_sig_extract::tripwire::ZeroVerifiedTripwire;
use bitcoin_sig_extract::types::SigRecord;
use bitcoin_sig_extract::utxo::UtxoSet;

const DEFAULT_TEST_DEADLINE: Duration = Duration::from_secs(30);

fn btc_chain() -> ChainParams {
    ChainParams::for_source(Source::Bitcoin)
}

fn orphan_block(n: u8) -> Block {
    let coinbase = Transaction {
        version: TxVersion::TWO,
        lock_time: LockTime::ZERO,
        input: vec![TxIn {
            previous_output: OutPoint::null(),
            script_sig: Builder::new().push_int(99).into_script(),
            sequence: Sequence::MAX,
            witness: Witness::new(),
        }],
        output: vec![TxOut {
            value: Amount::from_sat(1_000),
            script_pubkey: ScriptBuf::new(),
        }],
    };
    let mut txdata = vec![coinbase];
    for i in 0..n {
        let fake_op = OutPoint {
            txid: bitcoin::Txid::from_raw_hash(bitcoin::hashes::sha256d::Hash::from_byte_array(
                [i; 32],
            )),
            vout: 0,
        };
        let tx = Transaction {
            version: TxVersion::TWO,
            lock_time: LockTime::ZERO,
            input: vec![TxIn {
                previous_output: fake_op,
                script_sig: Builder::new().push_int(i as i64).into_script(),
                sequence: Sequence::MAX,
                witness: Witness::new(),
            }],
            output: vec![TxOut {
                value: Amount::from_sat(500),
                script_pubkey: ScriptBuf::new(),
            }],
        };
        txdata.push(tx);
    }
    Block {
        header: BlockHeader {
            version: BlockVersion::TWO,
            prev_blockhash: BlockHash::all_zeros(),
            merkle_root: TxMerkleNode::all_zeros(),
            time: 1_700_000_000,
            bits: CompactTarget::from_consensus(0x1d00_ffff),
            nonce: 0,
        },
        txdata,
    }
}

fn p2pkh_block(secp: &Secp256k1<bitcoin::secp256k1::All>, funding_value: u64) -> (Block, [u8; 33]) {
    let sk = test_secret_key(42_001);
    let pk = bitcoin::secp256k1::PublicKey::from_secret_key(secp, &sk);
    let p2pkh_spk = ScriptBuf::new_p2pkh(&bitcoin::PublicKey::new(pk).pubkey_hash());

    let prev_tx = Transaction {
        version: TxVersion::TWO,
        lock_time: LockTime::ZERO,
        input: vec![TxIn {
            previous_output: OutPoint::null(),
            script_sig: Builder::new().push_int(1).into_script(),
            sequence: Sequence::MAX,
            witness: Witness::new(),
        }],
        output: vec![TxOut {
            value: Amount::from_sat(funding_value),
            script_pubkey: p2pkh_spk.clone(),
        }],
    };
    let prev_op = OutPoint {
        txid: prev_tx.compute_txid(),
        vout: 0,
    };

    let mut spend_tx = Transaction {
        version: TxVersion::TWO,
        lock_time: LockTime::ZERO,
        input: vec![TxIn {
            previous_output: prev_op,
            script_sig: ScriptBuf::new(),
            sequence: Sequence::MAX,
            witness: Witness::new(),
        }],
        output: vec![TxOut {
            value: Amount::from_sat(funding_value - 1_000),
            script_pubkey: p2pkh_spk.clone(),
        }],
    };

    let cache = SighashCache::new(&spend_tx);
    let sighash: [u8; 32] = cache
        .legacy_signature_hash(0, &p2pkh_spk, EcdsaSighashType::All.to_u32())
        .expect("legacy sighash")
        .to_byte_array();

    let msg = Message::from_digest(sighash);
    let sig = secp.sign_ecdsa(&msg, &sk);
    let mut sig_push: Vec<u8> = sig.serialize_der().to_vec();
    sig_push.push(EcdsaSighashType::All as u8);

    let compressed = pk.serialize();
    spend_tx.input[0].script_sig = Builder::new()
        .push_slice::<&bitcoin::script::PushBytes>(
            (&sig_push as &[u8]).try_into().expect("sig push len"),
        )
        .push_slice::<&bitcoin::script::PushBytes>(
            (&compressed as &[u8]).try_into().expect("pubkey push len"),
        )
        .into_script();

    let block = Block {
        header: BlockHeader {
            version: BlockVersion::TWO,
            prev_blockhash: BlockHash::all_zeros(),
            merkle_root: TxMerkleNode::all_zeros(),
            time: 1_700_000_000,
            bits: CompactTarget::from_consensus(0x1d00_ffff),
            nonce: 0,
        },
        txdata: vec![prev_tx, spend_tx],
    };
    (block, compressed)
}

#[test]
fn tracer_p2pkh_block_emits_one_sigrecord() {
    let secp = Secp256k1::new();

    let sk = test_secret_key(42_002);
    let pk = bitcoin::secp256k1::PublicKey::from_secret_key(&secp, &sk);
    let compressed: [u8; 33] = pk.serialize();
    let p2pkh_spk = ScriptBuf::new_p2pkh(&bitcoin::PublicKey::new(pk).pubkey_hash());

    let prev_tx = Transaction {
        version: TxVersion::TWO,
        lock_time: LockTime::ZERO,
        input: vec![TxIn {
            previous_output: OutPoint::null(),
            script_sig: Builder::new().push_int(1).into_script(),
            sequence: Sequence::MAX,
            witness: Witness::new(),
        }],
        output: vec![TxOut {
            value: Amount::from_sat(100_000),
            script_pubkey: p2pkh_spk.clone(),
        }],
    };
    let prev_op = OutPoint {
        txid: prev_tx.compute_txid(),
        vout: 0,
    };

    let mut spend_tx = Transaction {
        version: TxVersion::TWO,
        lock_time: LockTime::ZERO,
        input: vec![TxIn {
            previous_output: prev_op,
            script_sig: ScriptBuf::new(),
            sequence: Sequence::MAX,
            witness: Witness::new(),
        }],
        output: vec![TxOut {
            value: Amount::from_sat(99_000),
            script_pubkey: p2pkh_spk.clone(),
        }],
    };

    let cache = SighashCache::new(&spend_tx);
    let sighash = cache
        .legacy_signature_hash(0, &p2pkh_spk, EcdsaSighashType::All.to_u32())
        .expect("legacy sighash");
    let sighash_bytes: [u8; 32] = sighash.to_byte_array();

    let msg = Message::from_digest(sighash_bytes);
    let sig = secp.sign_ecdsa(&msg, &sk);
    let der: Vec<u8> = sig.serialize_der().to_vec();
    let mut sig_push: Vec<u8> = der;
    sig_push.push(EcdsaSighashType::All as u8);

    spend_tx.input[0].script_sig = Builder::new()
        .push_slice::<&bitcoin::script::PushBytes>(
            (&sig_push as &[u8]).try_into().expect("sig push len"),
        )
        .push_slice::<&bitcoin::script::PushBytes>(
            (&compressed as &[u8]).try_into().expect("pubkey push len"),
        )
        .into_script();

    let block = Block {
        header: BlockHeader {
            version: BlockVersion::TWO,
            prev_blockhash: BlockHash::all_zeros(),
            merkle_root: TxMerkleNode::all_zeros(),
            time: 1_700_000_000,
            bits: CompactTarget::from_consensus(0x1d00_ffff),
            nonce: 0,
        },
        txdata: vec![prev_tx, spend_tx],
    };

    let utxo = UtxoSet::with_capacity(8);

    let mut sink = RecordingSink::default();
    let orphan_path =
        std::env::temp_dir().join(format!("tracer-orphans-{}.jsonl", std::process::id()));
    let _ = std::fs::remove_file(&orphan_path);
    let mut orphan_sink = OrphanSink::open(&orphan_path).expect("open orphan sink");

    extract_block(
        &secp,
        &utxo,
        &block,
        850_000,
        DEFAULT_TEST_DEADLINE,
        &mut sink,
        &mut orphan_sink,
        &btc_chain(),
    )
    .expect("extract_block");

    let records = sink.records();
    assert_eq!(records.len(), 1, "one submit_block call recorded");
    let (height, sigs) = &records[0];
    assert_eq!(*height, 850_000);
    assert_eq!(sigs.len(), 1, "one SigRecord");
    let s = &sigs[0];
    assert_eq!(s.algo, SigAlgo::Ecdsa);
    assert_eq!(
        &s.q[..],
        &compressed[..],
        "pubkey is the 33-byte compressed SEC1 form"
    );
    assert_eq!(
        &s.h[..],
        &sighash_bytes[..],
        "msg_hash matches signed sighash"
    );
    assert_eq!(s.r.len(), 32, "r is 32-byte big-endian");
    assert_eq!(s.s.len(), 32, "s is 32-byte big-endian");
    let mut compact = [0u8; 64];
    compact[..32].copy_from_slice(&s.r);
    compact[32..].copy_from_slice(&s.s);
    let rebuilt = bitcoin::secp256k1::ecdsa::Signature::from_compact(&compact)
        .expect("rebuild sig from (r,s)");
    secp.verify_ecdsa(&msg, &rebuilt, &pk)
        .expect("recorded sig verifies against the test privkey");
}

#[test]
fn non_canonical_der_lands_as_sigrecord() {
    let secp = Secp256k1::new();
    let sk = test_secret_key(42_003);
    let pk = bitcoin::secp256k1::PublicKey::from_secret_key(&secp, &sk);
    let compressed: [u8; 33] = pk.serialize();
    let p2pkh_spk = ScriptBuf::new_p2pkh(&bitcoin::PublicKey::new(pk).pubkey_hash());

    let prev_tx = Transaction {
        version: TxVersion::TWO,
        lock_time: LockTime::ZERO,
        input: vec![TxIn {
            previous_output: OutPoint::null(),
            script_sig: Builder::new().push_int(7).into_script(),
            sequence: Sequence::MAX,
            witness: Witness::new(),
        }],
        output: vec![TxOut {
            value: Amount::from_sat(200_000),
            script_pubkey: p2pkh_spk.clone(),
        }],
    };
    let prev_op = OutPoint {
        txid: prev_tx.compute_txid(),
        vout: 0,
    };

    let mut spend_tx = Transaction {
        version: TxVersion::TWO,
        lock_time: LockTime::ZERO,
        input: vec![TxIn {
            previous_output: prev_op,
            script_sig: ScriptBuf::new(),
            sequence: Sequence::MAX,
            witness: Witness::new(),
        }],
        output: vec![TxOut {
            value: Amount::from_sat(199_000),
            script_pubkey: p2pkh_spk.clone(),
        }],
    };

    let cache = SighashCache::new(&spend_tx);
    let sighash: [u8; 32] = cache
        .legacy_signature_hash(0, &p2pkh_spk, EcdsaSighashType::All.to_u32())
        .expect("legacy sighash")
        .to_byte_array();

    let msg = Message::from_digest(sighash);
    let sig = secp.sign_ecdsa(&msg, &sk);
    let canonical_der: Vec<u8> = sig.serialize_der().to_vec();
    assert_eq!(canonical_der[0], 0x30, "DER starts with SEQUENCE tag");
    let body_len = canonical_der[1];
    let mut non_canonical = Vec::with_capacity(canonical_der.len() + 1);
    non_canonical.push(0x30);
    non_canonical.push(0x81);
    non_canonical.push(body_len);
    non_canonical.extend_from_slice(&canonical_der[2..]);
    bitcoin::secp256k1::ecdsa::Signature::from_der_lax(&non_canonical)
        .expect("from_der_lax accepts the BER-form sig");

    let mut sig_push = non_canonical;
    sig_push.push(EcdsaSighashType::All as u8);

    spend_tx.input[0].script_sig = Builder::new()
        .push_slice::<&bitcoin::script::PushBytes>(
            (&sig_push as &[u8]).try_into().expect("sig push len"),
        )
        .push_slice::<&bitcoin::script::PushBytes>(
            (&compressed as &[u8]).try_into().expect("pubkey push len"),
        )
        .into_script();

    let block = Block {
        header: BlockHeader {
            version: BlockVersion::TWO,
            prev_blockhash: BlockHash::all_zeros(),
            merkle_root: TxMerkleNode::all_zeros(),
            time: 1_300_000_000,
            bits: CompactTarget::from_consensus(0x1d00_ffff),
            nonce: 0,
        },
        txdata: vec![prev_tx, spend_tx],
    };

    let utxo = UtxoSet::with_capacity(8);
    let mut sink = RecordingSink::default();
    let orphan_path = std::env::temp_dir().join(format!(
        "non-canonical-der-orphans-{}.jsonl",
        std::process::id()
    ));
    let _ = std::fs::remove_file(&orphan_path);
    let mut orphan_sink = OrphanSink::open(&orphan_path).expect("open orphan sink");

    extract_block(
        &secp,
        &utxo,
        &block,
        200_000,
        DEFAULT_TEST_DEADLINE,
        &mut sink,
        &mut orphan_sink,
        &btc_chain(),
    )
    .expect("extract_block");

    let records = sink.records();
    assert_eq!(records.len(), 1);
    let (_, sigs) = &records[0];
    assert_eq!(
        sigs.len(),
        1,
        "non-canonical DER sig must land as a SigRecord, not be silently dropped \
         (looks_like_der_sig was rejecting these — blocker 05)"
    );
    assert_eq!(sigs[0].algo, SigAlgo::Ecdsa);
    assert_eq!(&sigs[0].q[..], &compressed[..]);
}

struct SlowSubmitSink {
    min_deadline: Duration,
}

impl SubmitSink for SlowSubmitSink {
    fn submit_block(
        &mut self,
        _height: u32,
        _sigs: &[SigRecord],
        deadline: Duration,
    ) -> anyhow::Result<SubmitOutcome> {
        if deadline < self.min_deadline {
            anyhow::bail!(
                "submit deadline {:?} exceeded (need {:?})",
                deadline,
                self.min_deadline,
            );
        }
        Ok(SubmitOutcome {
            bundles: 0,
            accepted: 0,
            rejected: 0,
        })
    }
}

#[test]
fn submit_deadline_exceeded_halts() {
    let secp = Secp256k1::new();
    let (block, _) = p2pkh_block(&secp, 100_000);
    let utxo = UtxoSet::with_capacity(8);
    let orphan_path = std::env::temp_dir().join(format!(
        "submit-timeout-orphans-{}.jsonl",
        std::process::id()
    ));
    let _ = std::fs::remove_file(&orphan_path);
    let mut orphan_sink = OrphanSink::open(&orphan_path).expect("open orphan sink");

    let mut sink = SlowSubmitSink {
        min_deadline: Duration::from_secs(60),
    };
    let err = extract_block(
        &secp,
        &utxo,
        &block,
        500,
        Duration::from_millis(100),
        &mut sink,
        &mut orphan_sink,
        &btc_chain(),
    )
    .expect_err("short deadline must produce Err");
    let full = format!("{err:#}");
    assert!(
        full.contains("deadline") || full.contains("timeout"),
        "err must surface the deadline/timeout: {full}"
    );
}

#[test]
fn server_rejection_halts_and_leaves_no_partial_state() {
    let secp = Secp256k1::new();
    let block1 = p2pkh_block(&secp, 100_000).0;
    let block2 = p2pkh_block(&secp, 200_000).0;

    let utxo = UtxoSet::with_capacity(16);
    let orphan_path = std::env::temp_dir().join(format!(
        "server-reject-orphans-{}.jsonl",
        std::process::id()
    ));
    let _ = std::fs::remove_file(&orphan_path);
    let mut orphan_sink = OrphanSink::open(&orphan_path).expect("open orphan sink");

    let mut sink = RecordingSink::default().fail_at(2, "rejected: source unregistered");

    extract_block(
        &secp,
        &utxo,
        &block1,
        100,
        DEFAULT_TEST_DEADLINE,
        &mut sink,
        &mut orphan_sink,
        &btc_chain(),
    )
    .expect("first block submits cleanly");
    assert_eq!(sink.records().len(), 1, "first block recorded");
    let (h, sigs) = &sink.records()[0];
    assert_eq!(*h, 100);
    assert_eq!(sigs.len(), 1);

    let err = extract_block(
        &secp,
        &utxo,
        &block2,
        101,
        DEFAULT_TEST_DEADLINE,
        &mut sink,
        &mut orphan_sink,
        &btc_chain(),
    )
    .expect_err("second block must return Err on server rejection");
    let full = format!("{err:#}");
    assert!(
        full.contains("source unregistered"),
        "err must surface the rejection message verbatim through the context chain: {full}"
    );

    assert_eq!(
        sink.records().len(),
        1,
        "no record for the rejected block — the failing call returned Err before recording"
    );

    let orphan_contents = std::fs::read_to_string(&orphan_path).unwrap_or_default();
    assert!(
        !orphan_contents.contains("\"blk\":101"),
        "no orphan records should have been written for the rejected block: {orphan_contents}"
    );
}

#[test]
fn server_rejection_block_with_orphans_still_writes_none() {
    let secp = Secp256k1::new();
    let block1 = p2pkh_block(&secp, 100_000).0;
    let block2 = orphan_block(3);

    let utxo = UtxoSet::with_capacity(16);
    let orphan_path = std::env::temp_dir().join(format!(
        "server-reject-orphans-block-{}.jsonl",
        std::process::id()
    ));
    let _ = std::fs::remove_file(&orphan_path);
    let mut orphan_sink = OrphanSink::open(&orphan_path).expect("open orphan sink");

    let mut sink = RecordingSink::default().fail_at(2, "rejected: source unregistered");

    extract_block(
        &secp,
        &utxo,
        &block1,
        100,
        DEFAULT_TEST_DEADLINE,
        &mut sink,
        &mut orphan_sink,
        &btc_chain(),
    )
    .expect("first block submits cleanly");

    let err = extract_block(
        &secp,
        &utxo,
        &block2,
        101,
        DEFAULT_TEST_DEADLINE,
        &mut sink,
        &mut orphan_sink,
        &btc_chain(),
    )
    .expect_err("rejected block must return Err");
    let full = format!("{err:#}");
    assert!(full.contains("source unregistered"), "got: {full}");

    let line_count = std::fs::read_to_string(&orphan_path)
        .unwrap_or_default()
        .lines()
        .count();
    assert_eq!(
        line_count, 0,
        "submit-then-orphan ordering: a rejected block must not leak any orphan rows"
    );

    let snap: std::collections::HashMap<_, _> =
        orphan_sink.counters().snapshot().into_iter().collect();
    assert_eq!(snap["total"], 0);
    assert_eq!(snap["missing_prevout"], 0);
}

fn p2tr_keypath_block(
    secp: &Secp256k1<bitcoin::secp256k1::All>,
    sk_bytes: [u8; 32],
    annex: Option<&[u8]>,
) -> (Block, XOnlyPublicKey) {
    let keypair = Keypair::from_seckey_slice(secp, &sk_bytes).expect("valid keypair");
    let tweaked = keypair.tap_tweak(secp, None);
    let tweaked_kp = tweaked.to_keypair();
    let (xonly_tweaked, _parity) = tweaked_kp.x_only_public_key();
    let tweaked_xonly = TweakedPublicKey::dangerous_assume_tweaked(xonly_tweaked);
    let p2tr_spk = ScriptBuf::new_p2tr_tweaked(tweaked_xonly);

    let prev_tx = Transaction {
        version: TxVersion::TWO,
        lock_time: LockTime::ZERO,
        input: vec![TxIn {
            previous_output: OutPoint::null(),
            script_sig: Builder::new().push_int(1).into_script(),
            sequence: Sequence::MAX,
            witness: Witness::new(),
        }],
        output: vec![TxOut {
            value: Amount::from_sat(100_000),
            script_pubkey: p2tr_spk.clone(),
        }],
    };
    let prev_op = OutPoint {
        txid: prev_tx.compute_txid(),
        vout: 0,
    };

    let mut spend_tx = Transaction {
        version: TxVersion::TWO,
        lock_time: LockTime::ZERO,
        input: vec![TxIn {
            previous_output: prev_op,
            script_sig: ScriptBuf::new(),
            sequence: Sequence::MAX,
            witness: Witness::new(),
        }],
        output: vec![TxOut {
            value: Amount::from_sat(99_000),
            script_pubkey: p2tr_spk.clone(),
        }],
    };

    let prevouts_vec = vec![TxOut {
        value: Amount::from_sat(100_000),
        script_pubkey: p2tr_spk.clone(),
    }];
    let prevouts = Prevouts::All(&prevouts_vec);
    let mut cache = SighashCache::new(&spend_tx);
    let sighash_type = TapSighashType::Default;
    let annex_wrapper = annex.map(|bytes| Annex::new(bytes).expect("annex must start with 0x50"));
    let sighash = cache
        .taproot_signature_hash(0, &prevouts, annex_wrapper, None, sighash_type)
        .expect("taproot key-path sighash");
    let msg = Message::from_digest(sighash.to_byte_array());

    let sig = secp.sign_schnorr_no_aux_rand(&msg, &tweaked_kp);
    let tap_sig = TaprootSignature {
        signature: sig,
        sighash_type,
    };

    let mut witness = Witness::new();
    witness.push(tap_sig.to_vec());
    if let Some(bytes) = annex {
        witness.push(bytes);
    }
    spend_tx.input[0].witness = witness;

    let block = Block {
        header: BlockHeader {
            version: BlockVersion::TWO,
            prev_blockhash: BlockHash::all_zeros(),
            merkle_root: TxMerkleNode::all_zeros(),
            time: 1_700_000_000,
            bits: CompactTarget::from_consensus(0x1d00_ffff),
            nonce: 0,
        },
        txdata: vec![prev_tx, spend_tx],
    };
    (block, xonly_tweaked)
}

#[test]
fn p2tr_keypath_no_annex_baseline() {
    let secp = Secp256k1::new();
    let sk = test_secret_key(42_004).secret_bytes();
    let (block, expected_q) = p2tr_keypath_block(&secp, sk, None);

    let utxo = UtxoSet::with_capacity(8);
    let mut sink = RecordingSink::default();
    let orphan_path = std::env::temp_dir().join(format!(
        "p2tr-keypath-baseline-{}.jsonl",
        std::process::id()
    ));
    let _ = std::fs::remove_file(&orphan_path);
    let mut orphan_sink = OrphanSink::open(&orphan_path).expect("open orphan sink");

    extract_block(
        &secp,
        &utxo,
        &block,
        850_000,
        DEFAULT_TEST_DEADLINE,
        &mut sink,
        &mut orphan_sink,
        &btc_chain(),
    )
    .expect("extract_block");

    let records = sink.records();
    assert_eq!(records.len(), 1);
    let (_, sigs) = &records[0];
    assert_eq!(sigs.len(), 1, "Taproot key-path sig must attribute");
    assert_eq!(sigs[0].algo, SigAlgo::Schnorr);
    assert_eq!(
        &sigs[0].q[..],
        &expected_q.serialize()[..],
        "Q must be the tweaked output x-only pubkey",
    );
}

fn p2tr_scriptpath_block(
    secp: &Secp256k1<bitcoin::secp256k1::All>,
    sk_bytes: [u8; 32],
    annex: Option<&[u8]>,
) -> (Block, XOnlyPublicKey) {
    let signing_kp = Keypair::from_seckey_slice(secp, &sk_bytes).expect("valid keypair");
    let (signing_xonly, _parity) = signing_kp.x_only_public_key();

    let tapscript = Builder::new()
        .push_x_only_key(&signing_xonly)
        .push_opcode(OP_CHECKSIG)
        .into_script();

    let taproot_info = TaprootBuilder::new()
        .add_leaf(0, tapscript.clone())
        .expect("add leaf")
        .finalize(secp, signing_xonly)
        .expect("finalize taptree");
    let output_key = taproot_info.output_key();
    let p2tr_spk = ScriptBuf::new_p2tr_tweaked(output_key);

    let prev_tx = Transaction {
        version: TxVersion::TWO,
        lock_time: LockTime::ZERO,
        input: vec![TxIn {
            previous_output: OutPoint::null(),
            script_sig: Builder::new().push_int(1).into_script(),
            sequence: Sequence::MAX,
            witness: Witness::new(),
        }],
        output: vec![TxOut {
            value: Amount::from_sat(100_000),
            script_pubkey: p2tr_spk.clone(),
        }],
    };
    let prev_op = OutPoint {
        txid: prev_tx.compute_txid(),
        vout: 0,
    };

    let mut spend_tx = Transaction {
        version: TxVersion::TWO,
        lock_time: LockTime::ZERO,
        input: vec![TxIn {
            previous_output: prev_op,
            script_sig: ScriptBuf::new(),
            sequence: Sequence::MAX,
            witness: Witness::new(),
        }],
        output: vec![TxOut {
            value: Amount::from_sat(99_000),
            script_pubkey: p2tr_spk.clone(),
        }],
    };

    let prevouts_vec = vec![TxOut {
        value: Amount::from_sat(100_000),
        script_pubkey: p2tr_spk.clone(),
    }];
    let prevouts = Prevouts::All(&prevouts_vec);
    let leaf_hash = TapLeafHash::from_script(&tapscript, LeafVersion::TapScript);
    let mut cache = SighashCache::new(&spend_tx);
    let sighash_type = TapSighashType::Default;
    let annex_wrapper = annex.map(|b| Annex::new(b).expect("annex must start with 0x50"));
    let sighash = cache
        .taproot_signature_hash(
            0,
            &prevouts,
            annex_wrapper,
            Some((leaf_hash, u32::MAX)),
            sighash_type,
        )
        .expect("script-path sighash");
    let msg = Message::from_digest(sighash.to_byte_array());

    let sig = secp.sign_schnorr_no_aux_rand(&msg, &signing_kp);
    let tap_sig = TaprootSignature {
        signature: sig,
        sighash_type,
    };

    let control_block = taproot_info
        .control_block(&(tapscript.clone(), LeafVersion::TapScript))
        .expect("control block exists for this leaf");

    let mut witness = Witness::new();
    witness.push(tap_sig.to_vec());
    witness.push(tapscript.as_bytes());
    witness.push(control_block.serialize());
    if let Some(bytes) = annex {
        witness.push(bytes);
    }
    spend_tx.input[0].witness = witness;

    let block = Block {
        header: BlockHeader {
            version: BlockVersion::TWO,
            prev_blockhash: BlockHash::all_zeros(),
            merkle_root: TxMerkleNode::all_zeros(),
            time: 1_700_000_000,
            bits: CompactTarget::from_consensus(0x1d00_ffff),
            nonce: 0,
        },
        txdata: vec![prev_tx, spend_tx],
    };
    (block, signing_xonly)
}

#[test]
fn p2tr_scriptpath_no_annex_baseline() {
    let secp = Secp256k1::new();
    let sk = test_secret_key(42_005).secret_bytes();
    let (block, expected_q) = p2tr_scriptpath_block(&secp, sk, None);

    let utxo = UtxoSet::with_capacity(8);
    let mut sink = RecordingSink::default();
    let orphan_path = std::env::temp_dir().join(format!(
        "p2tr-scriptpath-baseline-{}.jsonl",
        std::process::id()
    ));
    let _ = std::fs::remove_file(&orphan_path);
    let mut orphan_sink = OrphanSink::open(&orphan_path).expect("open orphan sink");

    extract_block(
        &secp,
        &utxo,
        &block,
        860_000,
        DEFAULT_TEST_DEADLINE,
        &mut sink,
        &mut orphan_sink,
        &btc_chain(),
    )
    .expect("extract_block");

    let records = sink.records();
    assert_eq!(records.len(), 1);
    let (_, sigs) = &records[0];
    assert_eq!(sigs.len(), 1, "Taproot script-path sig must attribute");
    assert_eq!(sigs[0].algo, SigAlgo::Schnorr);
    assert_eq!(
        &sigs[0].q[..],
        &expected_q.serialize()[..],
        "Q for script-path is the in-script pubkey, not the tweaked output key",
    );
}

#[test]
fn p2tr_keypath_with_annex_lands_as_sigrecord() {
    let secp = Secp256k1::new();
    let sk = test_secret_key(42_006).secret_bytes();
    let mut annex_bytes = vec![0x50u8];
    annex_bytes.extend_from_slice(b"annex-payload-bytes-for-test");
    let (block, expected_q) = p2tr_keypath_block(&secp, sk, Some(&annex_bytes));

    let utxo = UtxoSet::with_capacity(8);
    let mut sink = RecordingSink::default();
    let orphan_path =
        std::env::temp_dir().join(format!("p2tr-keypath-annex-{}.jsonl", std::process::id()));
    let _ = std::fs::remove_file(&orphan_path);
    let mut orphan_sink = OrphanSink::open(&orphan_path).expect("open orphan sink");

    extract_block(
        &secp,
        &utxo,
        &block,
        870_000,
        DEFAULT_TEST_DEADLINE,
        &mut sink,
        &mut orphan_sink,
        &btc_chain(),
    )
    .expect("extract_block");

    let records = sink.records();
    assert_eq!(records.len(), 1);
    let (_, sigs) = &records[0];
    assert_eq!(
        sigs.len(),
        1,
        "annex-bearing Taproot key-path input must land as a SigRecord, \
         not be skipped with skip_reason=annex"
    );
    assert_eq!(sigs[0].algo, SigAlgo::Schnorr);
    assert_eq!(&sigs[0].q[..], &expected_q.serialize()[..]);
}

#[test]
fn p2tr_scriptpath_with_annex_lands_as_sigrecord() {
    let secp = Secp256k1::new();
    let sk = test_secret_key(42_007).secret_bytes();
    let mut annex_bytes = vec![0x50u8];
    annex_bytes.extend_from_slice(b"script-path-annex-payload");
    let (block, expected_q) = p2tr_scriptpath_block(&secp, sk, Some(&annex_bytes));

    let utxo = UtxoSet::with_capacity(8);
    let mut sink = RecordingSink::default();
    let orphan_path = std::env::temp_dir().join(format!(
        "p2tr-scriptpath-annex-{}.jsonl",
        std::process::id()
    ));
    let _ = std::fs::remove_file(&orphan_path);
    let mut orphan_sink = OrphanSink::open(&orphan_path).expect("open orphan sink");

    extract_block(
        &secp,
        &utxo,
        &block,
        880_000,
        DEFAULT_TEST_DEADLINE,
        &mut sink,
        &mut orphan_sink,
        &btc_chain(),
    )
    .expect("extract_block");

    let records = sink.records();
    assert_eq!(records.len(), 1);
    let (_, sigs) = &records[0];
    assert_eq!(
        sigs.len(),
        1,
        "annex-bearing Taproot script-path input must land as a SigRecord"
    );
    assert_eq!(sigs[0].algo, SigAlgo::Schnorr);
    assert_eq!(&sigs[0].q[..], &expected_q.serialize()[..]);
}

#[test]
fn orphan_counters_match_jsonl_under_parallel_attribution() {
    let secp = Secp256k1::new();
    const N: u8 = 8;
    let block = orphan_block(N);

    let utxo = UtxoSet::with_capacity(8);
    let mut sink = RecordingSink::default();
    let orphan_path =
        std::env::temp_dir().join(format!("counter-invariant-{}.jsonl", std::process::id()));
    let _ = std::fs::remove_file(&orphan_path);
    let mut orphan_sink = OrphanSink::open(&orphan_path).expect("open orphan sink");

    extract_block(
        &secp,
        &utxo,
        &block,
        250,
        DEFAULT_TEST_DEADLINE,
        &mut sink,
        &mut orphan_sink,
        &btc_chain(),
    )
    .expect("orphan-bearing block extracts cleanly (no sigs to submit)");
    orphan_sink.flush().unwrap();

    let snap: std::collections::HashMap<_, _> =
        orphan_sink.counters().snapshot().into_iter().collect();
    let contents = std::fs::read_to_string(&orphan_path).unwrap();
    let line_count = contents.lines().count();

    assert_eq!(
        line_count, N as usize,
        "every missing-prevout input is one JSONL line"
    );
    assert_eq!(
        snap["total"], line_count as u64,
        "counter total == JSONL line count"
    );
    assert_eq!(snap["missing_prevout"], N as u64);

    for (k, v) in &snap {
        if *k == "total" || *k == "missing_prevout" {
            continue;
        }
        assert_eq!(
            *v, 0,
            "unrelated counter {k} should be 0 under a pure-missing_prevout block"
        );
    }
}

fn forkid_p2pkh_block(
    secp: &Secp256k1<bitcoin::secp256k1::All>,
    sk_bytes: [u8; 32],
    fork_id: u32,
    ht: u8,
) -> (Block, [u8; 33]) {
    let sk = SecretKey::from_slice(&sk_bytes).expect("valid secret key");
    let pk = bitcoin::secp256k1::PublicKey::from_secret_key(secp, &sk);
    let compressed: [u8; 33] = pk.serialize();
    let p2pkh_spk = ScriptBuf::new_p2pkh(&bitcoin::PublicKey::new(pk).pubkey_hash());

    let funding_value = 100_000u64;
    let prev_tx = Transaction {
        version: TxVersion::TWO,
        lock_time: LockTime::ZERO,
        input: vec![TxIn {
            previous_output: OutPoint::null(),
            script_sig: Builder::new().push_int(1).into_script(),
            sequence: Sequence::MAX,
            witness: Witness::new(),
        }],
        output: vec![TxOut {
            value: Amount::from_sat(funding_value),
            script_pubkey: p2pkh_spk.clone(),
        }],
    };
    let prev_op = OutPoint {
        txid: prev_tx.compute_txid(),
        vout: 0,
    };

    let mut spend_tx = Transaction {
        version: TxVersion::TWO,
        lock_time: LockTime::ZERO,
        input: vec![TxIn {
            previous_output: prev_op,
            script_sig: ScriptBuf::new(),
            sequence: Sequence::MAX,
            witness: Witness::new(),
        }],
        output: vec![TxOut {
            value: Amount::from_sat(funding_value - 1_000),
            script_pubkey: p2pkh_spk.clone(),
        }],
    };

    let sighash = forkid_sighash(
        &spend_tx,
        0,
        p2pkh_spk.as_script(),
        funding_value,
        ht,
        fork_id,
    );
    let msg = Message::from_digest(sighash);
    let sig = secp.sign_ecdsa(&msg, &sk);
    let mut sig_push: Vec<u8> = sig.serialize_der().to_vec();
    sig_push.push(ht);

    spend_tx.input[0].script_sig = Builder::new()
        .push_slice::<&bitcoin::script::PushBytes>(
            (&sig_push as &[u8]).try_into().expect("sig push len"),
        )
        .push_slice::<&bitcoin::script::PushBytes>(
            (&compressed as &[u8]).try_into().expect("pubkey push len"),
        )
        .into_script();

    let block = Block {
        header: BlockHeader {
            version: BlockVersion::TWO,
            prev_blockhash: BlockHash::all_zeros(),
            merkle_root: TxMerkleNode::all_zeros(),
            time: 1_700_000_000,
            bits: CompactTarget::from_consensus(0x1d00_ffff),
            nonce: 0,
        },
        txdata: vec![prev_tx, spend_tx],
    };
    (block, compressed)
}

#[test]
fn forkid_p2pkh_attributes_under_bitcoin_cash_params() {
    let secp = Secp256k1::new();
    let (block, compressed) =
        forkid_p2pkh_block(&secp, test_secret_key(42_008).secret_bytes(), 0, 0x41);
    let chain = ChainParams::for_source(Source::BitcoinCash);

    let utxo = UtxoSet::with_capacity(8);
    let mut sink = RecordingSink::default();
    let orphan_path = std::env::temp_dir().join(format!("forkid-bch-{}.jsonl", std::process::id()));
    let _ = std::fs::remove_file(&orphan_path);
    let mut orphan_sink = OrphanSink::open(&orphan_path).expect("open orphan sink");

    extract_block(
        &secp,
        &utxo,
        &block,
        600_000,
        DEFAULT_TEST_DEADLINE,
        &mut sink,
        &mut orphan_sink,
        &chain,
    )
    .expect("extract_block");

    let records = sink.records();
    assert_eq!(records.len(), 1);
    let (_, sigs) = &records[0];
    assert_eq!(
        sigs.len(),
        1,
        "a BCH FORKID P2PKH sig must attribute under bitcoin-cash params",
    );
    assert_eq!(sigs[0].algo, SigAlgo::Ecdsa);
    assert_eq!(
        &sigs[0].q[..],
        &compressed[..],
        "Q is the compressed signer pubkey"
    );
    assert_eq!(
        sigs[0].ht, 0x41,
        "the on-wire SIGHASH_ALL|FORKID byte is preserved"
    );
}

#[test]
fn btg_forkid_input_attributes_at_fork_height() {
    let secp = Secp256k1::new();
    let (block, compressed) =
        forkid_p2pkh_block(&secp, test_secret_key(42_009).secret_bytes(), 79, 0x41);
    let chain = ChainParams::for_source(Source::BitcoinGold);

    let utxo = UtxoSet::with_capacity(8);
    let mut sink = RecordingSink::default();
    let orphan_path = std::env::temp_dir().join(format!("btg-at-{}.jsonl", std::process::id()));
    let _ = std::fs::remove_file(&orphan_path);
    let mut orphan_sink = OrphanSink::open(&orphan_path).expect("open orphan sink");

    extract_block(
        &secp,
        &utxo,
        &block,
        491_407,
        DEFAULT_TEST_DEADLINE,
        &mut sink,
        &mut orphan_sink,
        &chain,
    )
    .expect("extract_block");

    let (_, sigs) = &sink.records()[0];
    assert_eq!(
        sigs.len(),
        1,
        "BTG FORKID sig attributes at the fork height"
    );
    assert_eq!(&sigs[0].q[..], &compressed[..]);
}

#[test]
fn btg_core_input_attributes_below_fork_height() {
    let secp = Secp256k1::new();
    let (block, _) = p2pkh_block(&secp, 100_000);
    let chain = ChainParams::for_source(Source::BitcoinGold);

    let utxo = UtxoSet::with_capacity(8);
    let mut sink = RecordingSink::default();
    let orphan_path = std::env::temp_dir().join(format!("btg-below-{}.jsonl", std::process::id()));
    let _ = std::fs::remove_file(&orphan_path);
    let mut orphan_sink = OrphanSink::open(&orphan_path).expect("open orphan sink");

    extract_block(
        &secp,
        &utxo,
        &block,
        491_406,
        DEFAULT_TEST_DEADLINE,
        &mut sink,
        &mut orphan_sink,
        &chain,
    )
    .expect("extract_block");

    let (_, sigs) = &sink.records()[0];
    assert_eq!(
        sigs.len(),
        1,
        "Core-digest sig attributes below the fork height on a FORKID chain"
    );
}

#[test]
fn btg_forkid_input_orphans_below_fork_height() {
    let secp = Secp256k1::new();
    let (block, _) = forkid_p2pkh_block(&secp, test_secret_key(42_010).secret_bytes(), 79, 0x41);
    let chain = ChainParams::for_source(Source::BitcoinGold);

    let utxo = UtxoSet::with_capacity(8);
    let mut sink = RecordingSink::default();
    let orphan_path = std::env::temp_dir().join(format!("btg-cross-{}.jsonl", std::process::id()));
    let _ = std::fs::remove_file(&orphan_path);
    let mut orphan_sink = OrphanSink::open(&orphan_path).expect("open orphan sink");

    extract_block(
        &secp,
        &utxo,
        &block,
        491_406,
        DEFAULT_TEST_DEADLINE,
        &mut sink,
        &mut orphan_sink,
        &chain,
    )
    .expect("extract_block");

    let (_, sigs) = &sink.records()[0];
    assert!(
        sigs.is_empty(),
        "a FORKID sig below the fork height must orphan (Core digest in effect), not attribute",
    );
}

#[test]
fn wrong_chain_block_yields_zero_verified_and_trips_tripwire() {
    let secp = Secp256k1::new();
    let (block, _) = forkid_p2pkh_block(&secp, test_secret_key(42_011).secret_bytes(), 0, 0x41);
    let wrong_chain = ChainParams::for_source(Source::Bitcoin);

    let utxo = UtxoSet::with_capacity(8);
    let mut sink = RecordingSink::default();
    let orphan_path =
        std::env::temp_dir().join(format!("wrong-chain-{}.jsonl", std::process::id()));
    let _ = std::fs::remove_file(&orphan_path);
    let mut orphan_sink = OrphanSink::open(&orphan_path).expect("open orphan sink");

    let outcome = extract_block(
        &secp,
        &utxo,
        &block,
        600_000,
        DEFAULT_TEST_DEADLINE,
        &mut sink,
        &mut orphan_sink,
        &wrong_chain,
    )
    .expect("extract_block");

    assert_eq!(
        outcome.verified, 0,
        "no BCH sig verifies under Bitcoin Core params"
    );
    assert_eq!(
        outcome.unverified_attempts, 1,
        "the un-verifiable BCH sig is counted as a processed-but-unverified attempt",
    );

    let mut tw = ZeroVerifiedTripwire::new();
    tw.observe_block(outcome.verified, outcome.unverified_attempts);
    let err = tw
        .checkpoint()
        .expect_err("a window that processed a sig and verified none must abort");
    assert!(
        err.to_string().contains("SIGHASH_FORKID"),
        "the abort names FORKID as the likely cause",
    );
}
