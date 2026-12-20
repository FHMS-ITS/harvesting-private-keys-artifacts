use bitcoin::consensus::serialize;
use bitcoin::hashes::{sha256d, Hash};
use bitcoin::{Script, Transaction};

const SIGHASH_BASE_MASK: u8 = 0x1f;
const SIGHASH_NONE: u8 = 2;
const SIGHASH_SINGLE: u8 = 3;
const SIGHASH_ANYONECANPAY: u8 = 0x80;

pub fn forkid_sighash(
    tx: &Transaction,
    input_idx: usize,
    script_code: &Script,
    value_sat: u64,
    hashtype_byte: u8,
    fork_id: u32,
) -> [u8; 32] {
    let base = hashtype_byte & SIGHASH_BASE_MASK;
    let anyonecanpay = hashtype_byte & SIGHASH_ANYONECANPAY != 0;
    let zero = [0u8; 32];

    let hash_prevouts = if !anyonecanpay {
        let mut data = Vec::new();
        for inp in &tx.input {
            data.extend_from_slice(&serialize(&inp.previous_output));
        }
        dsha256(&data)
    } else {
        zero
    };

    let hash_sequence = if !anyonecanpay && base != SIGHASH_SINGLE && base != SIGHASH_NONE {
        let mut data = Vec::new();
        for inp in &tx.input {
            data.extend_from_slice(&serialize(&inp.sequence));
        }
        dsha256(&data)
    } else {
        zero
    };

    let hash_outputs = if base != SIGHASH_SINGLE && base != SIGHASH_NONE {
        let mut data = Vec::new();
        for out in &tx.output {
            data.extend_from_slice(&serialize(out));
        }
        dsha256(&data)
    } else if base == SIGHASH_SINGLE && input_idx < tx.output.len() {
        dsha256(&serialize(&tx.output[input_idx]))
    } else {
        zero
    };

    let n_hashtype: u32 = (fork_id << 8) | (hashtype_byte as u32);

    let mut pre = Vec::new();
    pre.extend_from_slice(&serialize(&tx.version));
    pre.extend_from_slice(&hash_prevouts);
    pre.extend_from_slice(&hash_sequence);
    pre.extend_from_slice(&serialize(&tx.input[input_idx].previous_output));
    pre.extend_from_slice(&serialize(script_code));
    pre.extend_from_slice(&value_sat.to_le_bytes());
    pre.extend_from_slice(&serialize(&tx.input[input_idx].sequence));
    pre.extend_from_slice(&hash_outputs);
    pre.extend_from_slice(&serialize(&tx.lock_time));
    pre.extend_from_slice(&n_hashtype.to_le_bytes());

    dsha256(&pre)
}

fn dsha256(bytes: &[u8]) -> [u8; 32] {
    sha256d::Hash::hash(bytes).to_byte_array()
}

#[cfg(test)]
mod tests {
    use super::*;
    use bitcoin::absolute::LockTime;
    use bitcoin::sighash::{EcdsaSighashType, SighashCache};
    use bitcoin::transaction::Version as TxVersion;
    use bitcoin::{Amount, OutPoint, ScriptBuf, Sequence, Transaction, TxIn, TxOut, Txid, Witness};

    const KEYHASH: [u8; 20] = [0xab; 20];

    fn p2wpkh_spk() -> ScriptBuf {
        let mut v = vec![0x00u8, 0x14];
        v.extend_from_slice(&KEYHASH);
        ScriptBuf::from_bytes(v)
    }

    fn p2pkh_script_code() -> ScriptBuf {
        let mut v = vec![0x76u8, 0xa9, 0x14];
        v.extend_from_slice(&KEYHASH);
        v.extend_from_slice(&[0x88, 0xac]);
        ScriptBuf::from_bytes(v)
    }

    fn sample_tx() -> Transaction {
        let mk_in = |seed: u8, vout: u32, seq: u32| TxIn {
            previous_output: OutPoint {
                txid: Txid::from_byte_array([seed; 32]),
                vout,
            },
            script_sig: ScriptBuf::new(),
            sequence: Sequence(seq),
            witness: Witness::new(),
        };
        Transaction {
            version: TxVersion::TWO,
            lock_time: LockTime::from_consensus(500_000),
            input: vec![mk_in(0x11, 0, 0xffff_fffe), mk_in(0x22, 7, 0xffff_ffff)],
            output: vec![
                TxOut {
                    value: Amount::from_sat(40_000),
                    script_pubkey: p2wpkh_spk(),
                },
                TxOut {
                    value: Amount::from_sat(9_000),
                    script_pubkey: p2pkh_script_code(),
                },
            ],
        }
    }

    #[test]
    fn matches_rust_bitcoin_bip143_for_fork_id_zero() {
        let tx = sample_tx();
        let value = 100_000u64;
        let spk = p2wpkh_spk();
        let script_code = p2pkh_script_code();

        for ht_byte in [0x01u8, 0x02, 0x03, 0x81, 0x82, 0x83] {
            let sighash_type = EcdsaSighashType::from_consensus(ht_byte as u32);
            let mut cache = SighashCache::new(&tx);
            let oracle: [u8; 32] = cache
                .p2wpkh_signature_hash(0, &spk, Amount::from_sat(value), sighash_type)
                .expect("rust-bitcoin BIP143 digest")
                .to_byte_array();

            let got = forkid_sighash(&tx, 0, &script_code, value, ht_byte, 0);
            assert_eq!(
                got, oracle,
                "fork_id=0 digest must equal plain BIP143 for sighash byte {ht_byte:#04x}",
            );
        }
    }

    #[test]
    fn single_with_input_index_past_outputs_matches_bip143() {
        let mk_in = |seed: u8, seq: u32| TxIn {
            previous_output: OutPoint {
                txid: Txid::from_byte_array([seed; 32]),
                vout: 0,
            },
            script_sig: ScriptBuf::new(),
            sequence: Sequence(seq),
            witness: Witness::new(),
        };
        let tx = Transaction {
            version: TxVersion::TWO,
            lock_time: LockTime::ZERO,
            input: vec![mk_in(0x33, 0xffff_fffe), mk_in(0x44, 0xffff_ffff)],
            output: vec![TxOut {
                value: Amount::from_sat(7_000),
                script_pubkey: p2wpkh_spk(),
            }],
        };
        let value = 50_000u64;
        let spk = p2wpkh_spk();
        let script_code = p2pkh_script_code();

        let mut cache = SighashCache::new(&tx);
        let oracle: [u8; 32] = cache
            .p2wpkh_signature_hash(1, &spk, Amount::from_sat(value), EcdsaSighashType::Single)
            .expect("rust-bitcoin BIP143 SINGLE digest")
            .to_byte_array();
        let got = forkid_sighash(&tx, 1, &script_code, value, 0x03, 0);
        assert_eq!(
            got, oracle,
            "degenerate SINGLE (idx past outputs) must match BIP143"
        );
    }

    #[test]
    fn fork_id_and_forkid_bit_change_the_digest() {
        let tx = sample_tx();
        let value = 100_000u64;
        let script_code = p2pkh_script_code();

        let plain = forkid_sighash(&tx, 0, &script_code, value, 0x01, 0);

        let btg = forkid_sighash(&tx, 0, &script_code, value, 0x01, 79);
        assert_ne!(plain, btg, "a non-zero fork id must change the digest");

        let with_bit = forkid_sighash(&tx, 0, &script_code, value, 0x41, 0);
        assert_ne!(
            plain, with_bit,
            "the 0x40 FORKID bit must change the digest"
        );

        let bch = forkid_sighash(&tx, 0, &script_code, value, 0x41, 0);
        let btg_wire = forkid_sighash(&tx, 0, &script_code, value, 0x41, 79);
        assert_ne!(
            bch, btg_wire,
            "different fork ids must yield different digests"
        );
    }
}
