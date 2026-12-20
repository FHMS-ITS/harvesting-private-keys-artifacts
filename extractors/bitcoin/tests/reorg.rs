use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::{anyhow, Result};
use bitcoin::absolute::LockTime;
use bitcoin::block::{Header as BlockHeader, Version as BlockVersion};
use bitcoin::hashes::Hash;
use bitcoin::script::Builder;
use bitcoin::secp256k1::{Message, Secp256k1, SecretKey};
use bitcoin::sighash::{EcdsaSighashType, SighashCache};
use bitcoin::transaction::Version as TxVersion;
use bitcoin::{
    Amount, Block, BlockHash, CompactTarget, OutPoint, ScriptBuf, Sequence, Transaction, TxIn,
    TxMerkleNode, TxOut, Txid, Witness,
};

use rand::{RngCore, SeedableRng};
use rand_chacha::ChaCha20Rng;

use bitcoin_sig_extract::block_source::BlockSource;
use bitcoin_sig_extract::chain::{ChainParams, Source};
use bitcoin_sig_extract::metrics::Metrics;
use bitcoin_sig_extract::orphan_sink::OrphanSink;
use bitcoin_sig_extract::progress::{self, BITCOIN_DEFAULT_REORG_WINDOW};
use bitcoin_sig_extract::submit_sink::RecordingSink;
use bitcoin_sig_extract::utxo::UtxoSet;
use bitcoin_sig_extract::{run_loop, LoopConfig};
use extractor_common::reorg::RingBuffer;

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

fn signed_block_salted(secp: &Secp256k1<bitcoin::secp256k1::All>, height: u32, salt: u32) -> Block {
    let sk = test_secret_key(90_000 + height as u64 + (salt as u64) * 1_000_000);
    let pk = bitcoin::secp256k1::PublicKey::from_secret_key(secp, &sk);
    let p2pkh_spk = ScriptBuf::new_p2pkh(&bitcoin::PublicKey::new(pk).pubkey_hash());
    let funding_value = 100_000u64 + height as u64 + salt as u64;

    let prev_tx = Transaction {
        version: TxVersion::TWO,
        lock_time: LockTime::ZERO,
        input: vec![TxIn {
            previous_output: OutPoint::null(),
            script_sig: Builder::new().push_int(height as i64).into_script(),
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

    Block {
        header: BlockHeader {
            version: BlockVersion::TWO,
            prev_blockhash: BlockHash::all_zeros(),
            merkle_root: TxMerkleNode::all_zeros(),
            time: 1_700_000_000 + height,
            bits: CompactTarget::from_consensus(0x1d00_ffff),
            nonce: height ^ (salt.wrapping_mul(0x9E37_79B9)),
        },
        txdata: vec![prev_tx, spend_tx],
    }
}

struct ReorgFakeSource {
    blocks: HashMap<u32, Block>,
    by_hash: HashMap<BlockHash, Block>,
    tip: u32,
    on_tip_poll: Mutex<Option<Box<dyn FnMut() + Send>>>,
}

impl ReorgFakeSource {
    fn from_plan(plan: &[(u32, u32)], tip: u32) -> Self {
        let secp = Secp256k1::new();
        let mut blocks = HashMap::new();
        let mut by_hash = HashMap::new();
        for &(h, salt) in plan {
            let b = signed_block_salted(&secp, h, salt);
            by_hash.insert(b.block_hash(), b.clone());
            blocks.insert(h, b);
        }
        Self {
            blocks,
            by_hash,
            tip,
            on_tip_poll: Mutex::new(None),
        }
    }

    fn set_on_tip_poll(&self, f: Box<dyn FnMut() + Send>) {
        *self.on_tip_poll.lock().unwrap() = Some(f);
    }
}

impl BlockSource for ReorgFakeSource {
    fn tip_height(&self) -> Result<u32> {
        if let Some(f) = self.on_tip_poll.lock().unwrap().as_mut() {
            f();
        }
        Ok(self.tip)
    }

    fn block_hashes(&self, heights: std::ops::RangeInclusive<u32>) -> Result<Vec<BlockHash>> {
        let mut out = Vec::new();
        for h in heights {
            let b = self
                .blocks
                .get(&h)
                .ok_or_else(|| anyhow!("fake source has no block at height {h}"))?;
            out.push(b.block_hash());
        }
        Ok(out)
    }

    fn fetch_block(&self, hash: &BlockHash) -> Result<Block> {
        self.by_hash
            .get(hash)
            .cloned()
            .ok_or_else(|| anyhow!("fake source has no block for hash {hash}"))
    }

    fn fetch_tx(&self, txid: &Txid) -> Result<Transaction> {
        Err(anyhow!(
            "fake source: unexpected fetch_tx({txid}) — self-contained blocks"
        ))
    }
}

fn base_config() -> LoopConfig {
    LoopConfig {
        start_height: 101,
        end_height: None,
        batch_size: 8,
        checkpoint_every: 2,
        poll_interval: Duration::from_millis(0),
        submit_deadline: Duration::from_secs(30),
    }
}

fn test_metrics() -> Metrics {
    Metrics::new(&prometheus::Registry::new(), "bitcoin").expect("register test metrics")
}

#[test]
fn reorg_reextracts_canonical_replacement_additively() {
    let dir = tempfile::tempdir().unwrap();
    let checkpoint_path = dir.path().join("utxo.bin");
    let progress_path = dir.path().join("progress.json");
    let orphans_path = dir.path().join("orphans.jsonl");
    let chain = ChainParams::for_source(Source::Bitcoin);

    let mut sink = RecordingSink::default();

    {
        let source = ReorgFakeSource::from_plan(&[(101, 0), (102, 0), (103, 0)], 103);
        let shutdown = Arc::new(AtomicBool::new(false));
        {
            let sd = shutdown.clone();
            let mut polls = 0u32;
            source.set_on_tip_poll(Box::new(move || {
                polls += 1;
                if polls >= 2 {
                    sd.store(true, Ordering::SeqCst);
                }
            }));
        }
        let utxo = UtxoSet::with_capacity(64);
        let mut orphan_sink = OrphanSink::open(&orphans_path).expect("open orphan sink");
        let config = base_config();
        run_loop(
            &source,
            &mut sink,
            &utxo,
            &mut orphan_sink,
            &chain,
            &checkpoint_path,
            &progress_path,
            &config,
            RingBuffer::new(BITCOIN_DEFAULT_REORG_WINDOW),
            &shutdown,
            &test_metrics(),
        )
        .expect("run 1 clean shutdown");
    }

    let run1_heights: Vec<u32> = sink.records().iter().map(|(h, _)| *h).collect();
    assert_eq!(
        run1_heights,
        vec![101, 102, 103],
        "run 1 extracts the original chain"
    );
    let orphan_102_r = {
        let (_, sigs) = sink
            .records()
            .iter()
            .find(|(h, _)| *h == 102)
            .expect("run 1 recorded a sig at 102");
        assert_eq!(sigs.len(), 1);
        sigs[0].r.clone()
    };

    let persisted = progress::load_optional(&progress_path).unwrap().unwrap();
    assert_eq!(persisted.reorg_buffer.heights(), vec![101, 102, 103]);

    {
        let source = ReorgFakeSource::from_plan(&[(101, 0), (102, 1), (103, 0)], 103);
        let shutdown = Arc::new(AtomicBool::new(false));
        {
            let sd = shutdown.clone();
            let mut polls = 0u32;
            source.set_on_tip_poll(Box::new(move || {
                polls += 1;
                if polls >= 2 {
                    sd.store(true, Ordering::SeqCst);
                }
            }));
        }

        let utxo = UtxoSet::with_capacity(64);
        bitcoin_sig_extract::checkpoint::load(&utxo, &checkpoint_path)
            .expect("load utxo snapshot for resume");
        let resumed = progress::load_optional(&progress_path).unwrap().unwrap();
        let reorg_buffer = if resumed.reorg_buffer.is_empty() {
            RingBuffer::new(BITCOIN_DEFAULT_REORG_WINDOW)
        } else {
            resumed.reorg_buffer
        };

        let mut orphan_sink = OrphanSink::open(&orphans_path).expect("open orphan sink");
        let mut config = base_config();
        config.start_height = resumed.last_checkpointed_height + 1;

        run_loop(
            &source,
            &mut sink,
            &utxo,
            &mut orphan_sink,
            &chain,
            &checkpoint_path,
            &progress_path,
            &config,
            reorg_buffer,
            &shutdown,
            &test_metrics(),
        )
        .expect("run 2 clean shutdown");
    }

    let all_heights: Vec<u32> = sink.records().iter().map(|(h, _)| *h).collect();

    assert_eq!(
        all_heights,
        vec![101, 102, 103, 102, 103],
        "run 2 must re-extract the canonical replacement from the divergent height 102",
    );

    let sigs_at_102: Vec<_> = sink
        .records()
        .iter()
        .filter(|(h, _)| *h == 102)
        .map(|(_, sigs)| sigs.clone())
        .collect();
    assert_eq!(
        sigs_at_102.len(),
        2,
        "both the orphaned and canonical 102 sigs are retained"
    );
    assert_eq!(
        sigs_at_102[0][0].r, orphan_102_r,
        "the original orphaned 102 sig is untouched (still the first-submitted record)",
    );
    assert_ne!(
        sigs_at_102[0][0].r, sigs_at_102[1][0].r,
        "the re-extracted canonical 102 sig differs from the orphaned one (distinct fork content)",
    );

    let after = progress::load_optional(&progress_path).unwrap().unwrap();
    assert_eq!(after.reorg_buffer.heights(), vec![101, 102, 103]);
    let secp = Secp256k1::new();
    let canonical_102 = signed_block_salted(&secp, 102, 1).block_hash();
    let snap = after.reorg_buffer.snapshot();
    assert_eq!(
        snap[1].hash, canonical_102,
        "buffer now carries the canonical (salt-1) 102 hash"
    );
}

#[test]
fn reorg_that_shortens_chain_rewinds_to_missing_height() {
    let dir = tempfile::tempdir().unwrap();
    let checkpoint_path = dir.path().join("utxo.bin");
    let progress_path = dir.path().join("progress.json");
    let orphans_path = dir.path().join("orphans.jsonl");
    let chain = ChainParams::for_source(Source::Bitcoin);

    let mut sink = RecordingSink::default();

    {
        let source = ReorgFakeSource::from_plan(&[(101, 0), (102, 0), (103, 0), (104, 0)], 104);
        let shutdown = Arc::new(AtomicBool::new(false));
        {
            let sd = shutdown.clone();
            let mut polls = 0u32;
            source.set_on_tip_poll(Box::new(move || {
                polls += 1;
                if polls >= 2 {
                    sd.store(true, Ordering::SeqCst);
                }
            }));
        }
        let utxo = UtxoSet::with_capacity(64);
        let mut orphan_sink = OrphanSink::open(&orphans_path).expect("open orphan sink");
        let config = base_config();
        run_loop(
            &source,
            &mut sink,
            &utxo,
            &mut orphan_sink,
            &chain,
            &checkpoint_path,
            &progress_path,
            &config,
            RingBuffer::new(BITCOIN_DEFAULT_REORG_WINDOW),
            &shutdown,
            &test_metrics(),
        )
        .expect("run 1 clean shutdown");
    }
    assert_eq!(
        sink.records().iter().map(|(h, _)| *h).collect::<Vec<_>>(),
        vec![101, 102, 103, 104],
    );

    {
        let source = ReorgFakeSource::from_plan(&[(101, 0), (102, 0), (103, 1)], 103);
        let shutdown = Arc::new(AtomicBool::new(false));
        {
            let sd = shutdown.clone();
            let mut polls = 0u32;
            source.set_on_tip_poll(Box::new(move || {
                polls += 1;
                if polls >= 2 {
                    sd.store(true, Ordering::SeqCst);
                }
            }));
        }
        let utxo = UtxoSet::with_capacity(64);
        bitcoin_sig_extract::checkpoint::load(&utxo, &checkpoint_path).expect("load utxo snapshot");
        let resumed = progress::load_optional(&progress_path).unwrap().unwrap();
        let reorg_buffer = resumed.reorg_buffer;
        let mut orphan_sink = OrphanSink::open(&orphans_path).expect("open orphan sink");
        let mut config = base_config();
        config.start_height = resumed.last_checkpointed_height + 1;

        run_loop(
            &source,
            &mut sink,
            &utxo,
            &mut orphan_sink,
            &chain,
            &checkpoint_path,
            &progress_path,
            &config,
            reorg_buffer,
            &shutdown,
            &test_metrics(),
        )
        .expect("run 2 clean shutdown");
    }

    let run2_heights: Vec<u32> = sink.records().iter().skip(4).map(|(h, _)| *h).collect();
    assert_eq!(
        run2_heights,
        vec![103],
        "the shortening reorg rewinds to the lowest divergent height (103) and re-extracts to tip",
    );
    let after = progress::load_optional(&progress_path).unwrap().unwrap();
    assert_eq!(after.reorg_buffer.heights(), vec![101, 102, 103]);
}
