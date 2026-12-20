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

fn signed_block(secp: &Secp256k1<bitcoin::secp256k1::All>, height: u32) -> Block {
    let sk = test_secret_key(90_000 + height as u64);
    let pk = bitcoin::secp256k1::PublicKey::from_secret_key(secp, &sk);
    let p2pkh_spk = ScriptBuf::new_p2pkh(&bitcoin::PublicKey::new(pk).pubkey_hash());
    let funding_value = 100_000u64 + height as u64;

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
            nonce: height,
        },
        txdata: vec![prev_tx, spend_tx],
    }
}

type TipPollHook = Box<dyn FnMut(&FakeBlockSource) + Send>;

struct FakeBlockSource {
    blocks: HashMap<u32, Block>,
    by_hash: HashMap<BlockHash, Block>,
    tip: Mutex<u32>,
    on_tip_poll: Mutex<Option<TipPollHook>>,
}

impl FakeBlockSource {
    fn new(heights: impl IntoIterator<Item = u32>, tip: u32) -> Self {
        let secp = Secp256k1::new();
        let mut blocks = HashMap::new();
        let mut by_hash = HashMap::new();
        for h in heights {
            let b = signed_block(&secp, h);
            by_hash.insert(b.block_hash(), b.clone());
            blocks.insert(h, b);
        }
        Self {
            blocks,
            by_hash,
            tip: Mutex::new(tip),
            on_tip_poll: Mutex::new(None),
        }
    }

    fn set_tip(&self, tip: u32) {
        *self.tip.lock().unwrap() = tip;
    }

    fn set_on_tip_poll(&self, f: TipPollHook) {
        *self.on_tip_poll.lock().unwrap() = Some(f);
    }
}

impl BlockSource for FakeBlockSource {
    fn tip_height(&self) -> Result<u32> {
        let current = *self.tip.lock().unwrap();
        if let Some(f) = self.on_tip_poll.lock().unwrap().as_mut() {
            f(self);
        }
        Ok(current)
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

fn base_config(poll: Duration) -> LoopConfig {
    LoopConfig {
        start_height: 101,
        end_height: None,
        batch_size: 8,
        checkpoint_every: 2,
        poll_interval: poll,
        submit_deadline: Duration::from_secs(30),
    }
}

fn test_metrics() -> Metrics {
    Metrics::new(&prometheus::Registry::new(), "bitcoin").expect("register test metrics")
}

#[test]
fn run_loop_increments_throughput_counters() {
    let dir = tempfile::tempdir().unwrap();
    let checkpoint_path = dir.path().join("utxo.bin");
    let progress_path = dir.path().join("progress.json");
    let orphans_path = dir.path().join("orphans.jsonl");

    let source = FakeBlockSource::new(1..=2, 2);
    let shutdown = Arc::new(AtomicBool::new(false));

    let utxo = UtxoSet::with_capacity(64);
    let metrics = test_metrics();
    let mut sink =
        RecordingSink::default().with_bundles_counter(metrics.bundles_submitted_total.clone());
    let mut orphan_sink = OrphanSink::open(&orphans_path).expect("open orphan sink");
    let chain = ChainParams::for_source(Source::Bitcoin);
    let config = LoopConfig {
        start_height: 1,
        end_height: Some(2),
        batch_size: 8,
        checkpoint_every: 2,
        poll_interval: Duration::from_millis(0),
        submit_deadline: Duration::from_secs(30),
    };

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
        &metrics,
    )
    .expect("bounded run to end_height");

    assert_eq!(sink.records().len(), 2, "both blocks submitted");
    assert_eq!(
        metrics.blocks_processed_total.get(),
        2,
        "two blocks processed"
    );
    assert_eq!(
        metrics.signatures_submitted_total.get(),
        2,
        "one signature per block"
    );
    assert_eq!(
        metrics.bundles_submitted_total.get(),
        2,
        "one bundle per block"
    );
}

#[test]
fn catches_up_then_follows_new_block_then_shuts_down() {
    let dir = tempfile::tempdir().unwrap();
    let checkpoint_path = dir.path().join("utxo.bin");
    let progress_path = dir.path().join("progress.json");
    let orphans_path = dir.path().join("orphans.jsonl");

    let source = FakeBlockSource::new(101..=104, 103);
    let shutdown = Arc::new(AtomicBool::new(false));

    {
        let sd = shutdown.clone();
        let mut polls = 0u32;
        source.set_on_tip_poll(Box::new(move |src| {
            polls += 1;
            match polls {
                1 => src.set_tip(104),
                n if n >= 3 => sd.store(true, Ordering::SeqCst),
                _ => {}
            }
        }));
    }

    let utxo = UtxoSet::with_capacity(64);
    let mut sink = RecordingSink::default();
    let mut orphan_sink = OrphanSink::open(&orphans_path).expect("open orphan sink");
    let chain = ChainParams::for_source(Source::Bitcoin);
    let config = base_config(Duration::from_millis(0));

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
    .expect("run_loop clean shutdown");

    let heights: Vec<u32> = sink.records().iter().map(|(h, _)| *h).collect();
    assert_eq!(
        heights,
        vec![101, 102, 103, 104],
        "catch-up publishes 101..=103, then follows the new tip 104",
    );
    for (_, sigs) in sink.records() {
        assert_eq!(sigs.len(), 1, "each self-contained block emits one sig");
    }

    let p = progress::load_optional(&progress_path)
        .expect("load progress")
        .expect("progress written on shutdown");
    assert!(
        p.last_checkpointed_height >= 104,
        "shutdown must flush a checkpoint >= the last published height; got {}",
        p.last_checkpointed_height,
    );
}

#[test]
fn shutdown_during_long_poll_sleep_wakes_promptly() {
    use std::time::Instant;

    let dir = tempfile::tempdir().unwrap();
    let checkpoint_path = dir.path().join("utxo.bin");
    let progress_path = dir.path().join("progress.json");
    let orphans_path = dir.path().join("orphans.jsonl");

    let source = FakeBlockSource::new(101..=103, 103);
    let shutdown = Arc::new(AtomicBool::new(false));

    let sd = shutdown.clone();
    let flipper = std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(200));
        sd.store(true, Ordering::SeqCst);
    });

    let utxo = UtxoSet::with_capacity(64);
    let mut sink = RecordingSink::default();
    let mut orphan_sink = OrphanSink::open(&orphans_path).expect("open orphan sink");
    let chain = ChainParams::for_source(Source::Bitcoin);
    let mut config = base_config(Duration::from_secs(60));
    config.start_height = 104;

    let t0 = Instant::now();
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
    .expect("run_loop wakes on shutdown and exits cleanly");
    let elapsed = t0.elapsed();
    flipper.join().unwrap();

    assert!(
        elapsed < Duration::from_secs(5),
        "shutdown must interrupt the 60s poll sleep promptly; took {elapsed:?}",
    );
    assert!(
        sink.records().is_empty(),
        "at-tip run with nothing new must publish nothing",
    );
}

#[test]
fn relaunch_resumes_at_cursor_plus_one_no_republish() {
    let dir = tempfile::tempdir().unwrap();
    let checkpoint_path = dir.path().join("utxo.bin");
    let progress_path = dir.path().join("progress.json");
    let orphans_path = dir.path().join("orphans.jsonl");

    let chain = ChainParams::for_source(Source::Bitcoin);

    {
        let source = FakeBlockSource::new(101..=103, 103);
        let shutdown = Arc::new(AtomicBool::new(false));
        {
            let sd = shutdown.clone();
            let mut polls = 0u32;
            source.set_on_tip_poll(Box::new(move |_src| {
                polls += 1;
                if polls >= 2 {
                    sd.store(true, Ordering::SeqCst);
                }
            }));
        }
        let utxo = UtxoSet::with_capacity(64);
        let mut sink = RecordingSink::default();
        let mut orphan_sink = OrphanSink::open(&orphans_path).expect("open orphan sink");
        let config = base_config(Duration::from_millis(0));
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
        .expect("first run clean shutdown");
        let heights: Vec<u32> = sink.records().iter().map(|(h, _)| *h).collect();
        assert_eq!(
            heights,
            vec![101, 102, 103],
            "first run publishes the catch-up range"
        );
    }

    let p = progress::load_optional(&progress_path).unwrap().unwrap();
    assert_eq!(p.last_checkpointed_height, 103);

    {
        let source = FakeBlockSource::new(101..=103, 103);
        let shutdown = Arc::new(AtomicBool::new(false));
        {
            let sd = shutdown.clone();
            source.set_on_tip_poll(Box::new(move |_src| {
                sd.store(true, Ordering::SeqCst);
            }));
        }
        let utxo = UtxoSet::with_capacity(64);
        bitcoin_sig_extract::checkpoint::load(&utxo, &checkpoint_path)
            .expect("load utxo snapshot for resume");
        let mut sink = RecordingSink::default();
        let mut orphan_sink = OrphanSink::open(&orphans_path).expect("open orphan sink");
        let mut config = base_config(Duration::from_millis(0));
        config.start_height = p.last_checkpointed_height + 1;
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
        .expect("relaunch clean shutdown");
        assert!(
            sink.records().is_empty(),
            "relaunch at cursor+1 with an unchanged tip must publish nothing: {:?}",
            sink.records().iter().map(|(h, _)| *h).collect::<Vec<_>>(),
        );
    }
}

#[test]
fn publishes_up_to_tip_no_finality_lag() {
    let dir = tempfile::tempdir().unwrap();
    let checkpoint_path = dir.path().join("utxo.bin");
    let progress_path = dir.path().join("progress.json");
    let orphans_path = dir.path().join("orphans.jsonl");

    let source = FakeBlockSource::new(101..=105, 105);
    let shutdown = Arc::new(AtomicBool::new(false));
    {
        let sd = shutdown.clone();
        let mut polls = 0u32;
        source.set_on_tip_poll(Box::new(move |_src| {
            polls += 1;
            if polls >= 2 {
                sd.store(true, Ordering::SeqCst);
            }
        }));
    }

    let utxo = UtxoSet::with_capacity(64);
    let mut sink = RecordingSink::default();
    let mut orphan_sink = OrphanSink::open(&orphans_path).expect("open orphan sink");
    let chain = ChainParams::for_source(Source::Bitcoin);
    let config = base_config(Duration::from_millis(0));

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
    .expect("run_loop clean shutdown");

    let last_published = sink.records().iter().map(|(h, _)| *h).max();
    assert_eq!(
        last_published,
        Some(105),
        "the loop must publish right up to the tip (105) with no finality lag",
    );
}

#[test]
fn end_height_run_terminates_at_end() {
    let dir = tempfile::tempdir().unwrap();
    let checkpoint_path = dir.path().join("utxo.bin");
    let progress_path = dir.path().join("progress.json");
    let orphans_path = dir.path().join("orphans.jsonl");

    let source = FakeBlockSource::new(101..=110, 110);
    let shutdown = Arc::new(AtomicBool::new(false));

    let utxo = UtxoSet::with_capacity(64);
    let mut sink = RecordingSink::default();
    let mut orphan_sink = OrphanSink::open(&orphans_path).expect("open orphan sink");
    let chain = ChainParams::for_source(Source::Bitcoin);
    let mut config = base_config(Duration::from_millis(0));
    config.end_height = Some(104);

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
    .expect("finite run terminates cleanly");

    let heights: Vec<u32> = sink.records().iter().map(|(h, _)| *h).collect();
    assert_eq!(
        heights,
        vec![101, 102, 103, 104],
        "an --end-height run publishes the inclusive range and stops (one-shot parity)",
    );
    let p = progress::load_optional(&progress_path).unwrap().unwrap();
    assert_eq!(
        p.last_checkpointed_height, 104,
        "final checkpoint at end_height"
    );
}
