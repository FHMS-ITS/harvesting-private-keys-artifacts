use crate::types::SpendType;
use bitcoin::script::Instruction;
use bitcoin::{Script, ScriptBuf, TapLeafHash, TxIn, TxOut};

#[derive(Debug, Clone)]
pub enum SighashSpec {
    Legacy {
        script_code: ScriptBuf,
    },
    P2wpkh {
        spk: ScriptBuf,
        value: u64,
    },
    P2wsh {
        witness_script: ScriptBuf,
        value: u64,
    },
    TaprootKey {
        annex: Option<Vec<u8>>,
    },
    TaprootScript {
        leaf_hash: TapLeafHash,
        codesep_positions: Vec<u32>,
        annex: Option<Vec<u8>>,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SigAlgo {
    Ecdsa,
    Schnorr,
}

#[derive(Debug, Clone)]
pub struct ClassifiedInput {
    pub sp: SpendType,
    pub algo: SigAlgo,
    pub sighash: SighashSpec,
    pub candidates: Vec<Vec<u8>>,
    pub sigs: Vec<Vec<u8>>,
    pub skip_reason: Option<&'static str>,
}

pub fn classify_input(spent: &TxOut, input: &TxIn) -> Option<ClassifiedInput> {
    let spk = spent.script_pubkey.as_ref();
    let witness: Vec<Vec<u8>> = input.witness.iter().map(|w| w.to_vec()).collect();
    let value = spent.value.to_sat();
    let script_sig = input.script_sig.as_ref();
    let spk_script = Script::from_bytes(spk);

    if spk_script.is_p2tr() {
        return Some(classify_taproot(spk, &witness));
    }

    if spk_script.is_p2wpkh() {
        return Some(classify_p2wpkh(spk, &witness, value));
    }
    if spk_script.is_p2wsh() {
        return Some(classify_p2wsh(&witness, value));
    }

    if spk_script.is_p2sh() {
        return Some(classify_p2sh(script_sig, &witness, value));
    }

    if spk_script.is_p2pkh() {
        return Some(classify_p2pkh(spk, script_sig));
    }
    if let Some(p2pk_pubkey) = p2pk_pubkey_bytes(spk) {
        return Some(classify_p2pk(spk, script_sig, &p2pk_pubkey));
    }

    if spk_script.is_multisig() {
        return Some(classify_bare_multisig(spk, script_sig));
    }

    classify_unknown(spk, script_sig, &witness)
}

fn p2pk_pubkey_bytes(spk: &[u8]) -> Option<Vec<u8>> {
    if spk.len() == 35 && spk[0] == 0x21 && spk[34] == 0xac {
        return Some(spk[1..34].to_vec());
    }
    if spk.len() == 67 && spk[0] == 0x41 && spk[66] == 0xac {
        return Some(spk[1..66].to_vec());
    }
    None
}

fn classify_taproot(spk: &[u8], witness: &[Vec<u8>]) -> ClassifiedInput {
    if witness.is_empty() {
        return ClassifiedInput {
            sp: SpendType::Unknown,
            algo: SigAlgo::Schnorr,
            sighash: SighashSpec::TaprootKey { annex: None },
            candidates: vec![],
            sigs: vec![],
            skip_reason: Some("empty_witness"),
        };
    }

    let (effective, annex_bytes): (&[Vec<u8>], Option<Vec<u8>>) = match witness.last() {
        Some(last) if witness.len() >= 2 && last.first() == Some(&0x50) => {
            (&witness[..witness.len() - 1], Some(last.clone()))
        }
        _ => (witness, None),
    };

    if effective.len() == 1 {
        let w0 = &effective[0];
        if matches!(w0.len(), 64 | 65) {
            let candidates = vec![spk[2..34].to_vec()];
            let sigs = vec![w0.clone()];
            return ClassifiedInput {
                sp: SpendType::TaprootKey,
                algo: SigAlgo::Schnorr,
                sighash: SighashSpec::TaprootKey { annex: annex_bytes },
                candidates,
                sigs,
                skip_reason: None,
            };
        }
        return ClassifiedInput {
            sp: SpendType::Unknown,
            algo: SigAlgo::Schnorr,
            sighash: SighashSpec::TaprootKey { annex: None },
            candidates: vec![],
            sigs: vec![],
            skip_reason: Some("no_candidate_verified"),
        };
    }

    if effective.len() >= 2 {
        let cb = effective.last().unwrap();
        let cb_ok = cb.len() >= 33 && (cb.len() - 33) % 32 == 0 && (cb[0] & 0xfe) == 0xc0;
        if !cb_ok {
            return ClassifiedInput {
                sp: SpendType::Unknown,
                algo: SigAlgo::Schnorr,
                sighash: SighashSpec::TaprootKey { annex: None },
                candidates: vec![],
                sigs: vec![],
                skip_reason: Some("no_candidate_verified"),
            };
        }
        let leaf_ver = cb[0] & 0xfe;
        let script = &effective[effective.len() - 2];
        let stack = &effective[..effective.len() - 2];
        let sigs: Vec<Vec<u8>> = stack
            .iter()
            .filter(|x| matches!(x.len(), 64 | 65))
            .cloned()
            .collect();

        if sigs.is_empty() {
            return ClassifiedInput {
                sp: SpendType::TaprootScript,
                algo: SigAlgo::Schnorr,
                sighash: SighashSpec::TaprootKey { annex: None },
                candidates: vec![],
                sigs: vec![],
                skip_reason: Some("no_sig_on_script_path"),
            };
        }
        if leaf_ver != 0xc0 {
            return ClassifiedInput {
                sp: SpendType::TaprootScript,
                algo: SigAlgo::Schnorr,
                sighash: SighashSpec::TaprootKey { annex: None },
                candidates: vec![],
                sigs,
                skip_reason: Some("non_tapscript_leaf"),
            };
        }

        let mut candidates: Vec<Vec<u8>> = parse_pushes(script)
            .into_iter()
            .filter(|p| p.len() == 32)
            .collect();
        for p in stack.iter().filter(|p| p.len() == 32) {
            candidates.push(p.clone());
        }
        let codesep_positions = op_codeseparator_positions(script);
        let leaf_hash = TapLeafHash::from_script(
            Script::from_bytes(script),
            bitcoin::taproot::LeafVersion::TapScript,
        );
        let _ = leaf_ver;
        return ClassifiedInput {
            sp: SpendType::TaprootScript,
            algo: SigAlgo::Schnorr,
            sighash: SighashSpec::TaprootScript {
                leaf_hash,
                codesep_positions,
                annex: annex_bytes,
            },
            candidates,
            sigs,
            skip_reason: None,
        };
    }

    ClassifiedInput {
        sp: SpendType::Unknown,
        algo: SigAlgo::Schnorr,
        sighash: SighashSpec::TaprootKey { annex: None },
        candidates: vec![],
        sigs: vec![],
        skip_reason: Some("no_candidate_verified"),
    }
}

fn classify_p2pkh(spk: &[u8], script_sig: &[u8]) -> ClassifiedInput {
    let pushes = parse_pushes(script_sig);
    let sigs: Vec<Vec<u8>> = pushes
        .iter()
        .filter(|p| looks_like_der_sig(p))
        .cloned()
        .collect();
    let candidates: Vec<Vec<u8>> = pushes
        .iter()
        .filter(|p| looks_like_pubkey(p))
        .cloned()
        .collect();
    ClassifiedInput {
        sp: SpendType::P2pkh,
        algo: SigAlgo::Ecdsa,
        sighash: SighashSpec::Legacy {
            script_code: ScriptBuf::from_bytes(spk.to_vec()),
        },
        candidates,
        sigs,
        skip_reason: None,
    }
}

fn classify_p2pk(spk: &[u8], script_sig: &[u8], pubkey: &[u8]) -> ClassifiedInput {
    let sigs: Vec<Vec<u8>> = parse_pushes(script_sig)
        .into_iter()
        .filter(|p| looks_like_der_sig(p))
        .collect();
    ClassifiedInput {
        sp: SpendType::P2pk,
        algo: SigAlgo::Ecdsa,
        sighash: SighashSpec::Legacy {
            script_code: ScriptBuf::from_bytes(spk.to_vec()),
        },
        candidates: vec![pubkey.to_vec()],
        sigs,
        skip_reason: None,
    }
}

fn classify_bare_multisig(spk: &[u8], script_sig: &[u8]) -> ClassifiedInput {
    let candidates: Vec<Vec<u8>> = parse_pushes(spk)
        .into_iter()
        .filter(|p| looks_like_pubkey(p))
        .collect();
    let sigs: Vec<Vec<u8>> = parse_pushes(script_sig)
        .into_iter()
        .filter(|p| looks_like_der_sig(p))
        .collect();
    ClassifiedInput {
        sp: SpendType::BareMultisig,
        algo: SigAlgo::Ecdsa,
        sighash: SighashSpec::Legacy {
            script_code: ScriptBuf::from_bytes(spk.to_vec()),
        },
        candidates,
        sigs,
        skip_reason: None,
    }
}

fn classify_p2sh(script_sig: &[u8], witness: &[Vec<u8>], value: u64) -> ClassifiedInput {
    let pushes = parse_pushes(script_sig);
    if pushes.is_empty() {
        return ClassifiedInput {
            sp: SpendType::P2sh,
            algo: SigAlgo::Ecdsa,
            sighash: SighashSpec::Legacy {
                script_code: ScriptBuf::new(),
            },
            candidates: vec![],
            sigs: vec![],
            skip_reason: Some("empty_p2sh_scriptsig"),
        };
    }
    let redeem = pushes.last().unwrap().clone();
    let redeem_script = Script::from_bytes(&redeem);

    if redeem_script.is_p2wpkh() {
        let mut ci = classify_p2wpkh(&redeem, witness, value);
        ci.sp = SpendType::P2shP2wpkh;
        return ci;
    }
    if redeem_script.is_p2wsh() {
        let mut ci = classify_p2wsh(witness, value);
        ci.sp = SpendType::P2shP2wsh;
        return ci;
    }

    let outer_pushes: &[Vec<u8>] = &pushes[..pushes.len() - 1];
    let sigs: Vec<Vec<u8>> = outer_pushes
        .iter()
        .filter(|p| looks_like_der_sig(p))
        .cloned()
        .collect();
    let mut candidates: Vec<Vec<u8>> = parse_pushes(&redeem)
        .into_iter()
        .filter(|p| looks_like_pubkey(p))
        .collect();
    for p in outer_pushes.iter().filter(|p| looks_like_pubkey(p)) {
        candidates.push(p.clone());
    }
    if looks_like_pubkey(&redeem) {
        candidates.push(redeem.clone());
    }
    ClassifiedInput {
        sp: SpendType::P2sh,
        algo: SigAlgo::Ecdsa,
        sighash: SighashSpec::Legacy {
            script_code: ScriptBuf::from_bytes(redeem),
        },
        candidates,
        sigs,
        skip_reason: None,
    }
}

fn classify_p2wpkh(spk: &[u8], witness: &[Vec<u8>], value: u64) -> ClassifiedInput {
    let spec = SighashSpec::P2wpkh {
        spk: ScriptBuf::from_bytes(spk.to_vec()),
        value,
    };
    if witness.len() != 2 {
        return ClassifiedInput {
            sp: SpendType::P2wpkh,
            algo: SigAlgo::Ecdsa,
            sighash: spec,
            candidates: vec![],
            sigs: vec![],
            skip_reason: Some("malformed_p2wpkh_witness"),
        };
    }
    let sig = witness[0].clone();
    let pubkey = witness[1].clone();
    let sigs = if looks_like_der_sig(&sig) {
        vec![sig]
    } else {
        vec![]
    };
    let candidates = if looks_like_pubkey(&pubkey) {
        vec![pubkey]
    } else {
        vec![]
    };
    ClassifiedInput {
        sp: SpendType::P2wpkh,
        algo: SigAlgo::Ecdsa,
        sighash: spec,
        candidates,
        sigs,
        skip_reason: None,
    }
}

fn classify_p2wsh(witness: &[Vec<u8>], value: u64) -> ClassifiedInput {
    if witness.is_empty() {
        return ClassifiedInput {
            sp: SpendType::P2wsh,
            algo: SigAlgo::Ecdsa,
            sighash: SighashSpec::P2wsh {
                witness_script: ScriptBuf::new(),
                value,
            },
            candidates: vec![],
            sigs: vec![],
            skip_reason: Some("empty_p2wsh_witness"),
        };
    }
    let witness_script = witness.last().unwrap().clone();
    let stack: &[Vec<u8>] = &witness[..witness.len() - 1];
    let sigs: Vec<Vec<u8>> = stack
        .iter()
        .filter(|p| looks_like_der_sig(p))
        .cloned()
        .collect();
    let mut candidates: Vec<Vec<u8>> = parse_pushes(&witness_script)
        .into_iter()
        .filter(|p| looks_like_pubkey(p))
        .collect();
    for p in stack.iter().filter(|p| looks_like_pubkey(p)) {
        candidates.push(p.clone());
    }
    ClassifiedInput {
        sp: SpendType::P2wsh,
        algo: SigAlgo::Ecdsa,
        sighash: SighashSpec::P2wsh {
            witness_script: ScriptBuf::from_bytes(witness_script),
            value,
        },
        candidates,
        sigs,
        skip_reason: None,
    }
}

fn classify_unknown(spk: &[u8], script_sig: &[u8], witness: &[Vec<u8>]) -> Option<ClassifiedInput> {
    let mut all_pushes: Vec<Vec<u8>> = parse_pushes(script_sig);
    all_pushes.extend(witness.iter().cloned());

    let sigs: Vec<Vec<u8>> = all_pushes
        .iter()
        .filter(|p| looks_like_der_sig(p))
        .cloned()
        .collect();
    if sigs.is_empty() {
        return None;
    }
    let mut candidates: Vec<Vec<u8>> = all_pushes
        .iter()
        .filter(|p| looks_like_pubkey(p))
        .cloned()
        .collect();
    candidates.extend(
        parse_pushes(spk)
            .into_iter()
            .filter(|p| looks_like_pubkey(p)),
    );

    Some(ClassifiedInput {
        sp: SpendType::Unknown,
        algo: SigAlgo::Ecdsa,
        sighash: SighashSpec::Legacy {
            script_code: ScriptBuf::from_bytes(spk.to_vec()),
        },
        candidates,
        sigs,
        skip_reason: None,
    })
}

pub fn parse_pushes(script: &[u8]) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    let s = Script::from_bytes(script);
    for inst in s.instructions() {
        match inst {
            Ok(Instruction::PushBytes(b)) => out.push(b.as_bytes().to_vec()),
            Ok(Instruction::Op(_)) => {}
            Err(_) => return out,
        }
    }
    out
}

pub fn op_codeseparator_positions(script: &[u8]) -> Vec<u32> {
    let mut positions = Vec::new();
    let mut i = 0usize;
    let l = script.len();
    while i < l {
        let op = script[i];
        if op == 0xab {
            positions.push(i as u32);
            i += 1;
        } else if (1..=0x4b).contains(&op) {
            i += 1 + op as usize;
        } else if op == 0x4c {
            if i + 1 >= l {
                return positions;
            }
            i += 2 + script[i + 1] as usize;
        } else if op == 0x4d {
            if i + 2 >= l {
                return positions;
            }
            let n = script[i + 1] as usize | ((script[i + 2] as usize) << 8);
            i += 3 + n;
        } else if op == 0x4e {
            if i + 4 >= l {
                return positions;
            }
            let n = script[i + 1] as usize
                | ((script[i + 2] as usize) << 8)
                | ((script[i + 3] as usize) << 16)
                | ((script[i + 4] as usize) << 24);
            i += 5 + n;
        } else {
            i += 1;
        }
    }
    positions
}

pub fn looks_like_der_sig(data: &[u8]) -> bool {
    let n = data.len();
    if !(9..=80).contains(&n) {
        return false;
    }
    data[0] == 0x30
}

pub fn looks_like_pubkey(data: &[u8]) -> bool {
    match data.len() {
        33 => matches!(data[0], 0x02 | 0x03),
        65 => data[0] == 0x04,
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::SpendType;
    use bitcoin::hashes::Hash;
    use bitcoin::{Amount, OutPoint, ScriptBuf, Sequence, TxIn, TxOut, Txid, Witness};

    fn fake_sig() -> Vec<u8> {
        vec![0x30, 0x07, 0x02, 0x01, 0x01, 0x02, 0x01, 0x01, 0x01]
    }

    fn fake_pk() -> Vec<u8> {
        let mut pk = vec![0x01u8; 33];
        pk[0] = 0x02;
        pk
    }

    fn script_push(data: &[u8]) -> Vec<u8> {
        assert!(data.len() <= 75, "use OP_PUSHDATA1 for larger pushes");
        let mut v = vec![data.len() as u8];
        v.extend_from_slice(data);
        v
    }

    fn txout(spk: Vec<u8>) -> TxOut {
        TxOut {
            value: Amount::from_sat(1_000),
            script_pubkey: ScriptBuf::from_bytes(spk),
        }
    }

    fn txin_legacy(script_sig: Vec<u8>) -> TxIn {
        TxIn {
            previous_output: OutPoint {
                txid: Txid::from_byte_array([0u8; 32]),
                vout: 0,
            },
            script_sig: ScriptBuf::from_bytes(script_sig),
            sequence: Sequence::MAX,
            witness: Witness::new(),
        }
    }

    fn txin_segwit(items: &[&[u8]]) -> TxIn {
        let mut w = Witness::new();
        for item in items {
            w.push(item);
        }
        TxIn {
            previous_output: OutPoint {
                txid: Txid::from_byte_array([0u8; 32]),
                vout: 0,
            },
            script_sig: ScriptBuf::new(),
            sequence: Sequence::MAX,
            witness: w,
        }
    }

    fn txin_with_both(script_sig: Vec<u8>, items: &[&[u8]]) -> TxIn {
        let mut w = Witness::new();
        for item in items {
            w.push(item);
        }
        TxIn {
            previous_output: OutPoint {
                txid: Txid::from_byte_array([0u8; 32]),
                vout: 0,
            },
            script_sig: ScriptBuf::from_bytes(script_sig),
            sequence: Sequence::MAX,
            witness: w,
        }
    }

    #[test]
    fn der_sig_happy_path() {
        assert!(looks_like_der_sig(&fake_sig()));
    }

    #[test]
    fn der_sig_boundary_lengths() {
        assert!(looks_like_der_sig(&{
            let mut v = vec![0x30u8];
            v.extend([0x01u8; 8]);
            v
        }));
        assert!(looks_like_der_sig(&{
            let mut v = vec![0x30u8];
            v.extend([0x01u8; 79]);
            v
        }));
        assert!(!looks_like_der_sig(&{
            let mut v = vec![0x30u8];
            v.extend([0x01u8; 7]);
            v
        }));
        assert!(!looks_like_der_sig(&{
            let mut v = vec![0x30u8];
            v.extend([0x01u8; 80]);
            v
        }));
    }

    #[test]
    fn der_sig_wrong_first_byte() {
        let mut sig = vec![0x31u8];
        sig.extend([0x00u8; 8]);
        assert!(!looks_like_der_sig(&sig));
    }

    #[test]
    fn pubkey_compressed_02() {
        assert!(looks_like_pubkey(&fake_pk()));
    }

    #[test]
    fn pubkey_compressed_03() {
        let mut pk = vec![0x01u8; 33];
        pk[0] = 0x03;
        assert!(looks_like_pubkey(&pk));
    }

    #[test]
    fn pubkey_uncompressed() {
        assert!(looks_like_pubkey(&[0x04u8; 65]));
    }

    #[test]
    fn pubkey_wrong_cases() {
        assert!(!looks_like_pubkey(&[0x05u8; 33]));
        assert!(!looks_like_pubkey(&[0x02u8; 32]));
        assert!(!looks_like_pubkey(&[0x04u8; 66]));
        assert!(!looks_like_pubkey(&[]));
    }

    #[test]
    fn parse_pushes_single_push() {
        let data = [0x61u8, 0x62, 0x63];
        let script = script_push(&data);
        assert_eq!(parse_pushes(&script), vec![data.to_vec()]);
    }

    #[test]
    fn parse_pushes_opcode_skipped() {
        let script = vec![0x51u8];
        assert!(parse_pushes(&script).is_empty());
    }

    #[test]
    fn parse_pushes_multiple() {
        let sig = fake_sig();
        let pk = fake_pk();
        let script = [script_push(&sig), script_push(&pk)].concat();
        let result = parse_pushes(&script);
        assert_eq!(result.len(), 2);
        assert_eq!(result[0], sig);
        assert_eq!(result[1], pk);
    }

    #[test]
    fn parse_pushes_truncated_stops_early() {
        let script = vec![0x05u8, 0x01, 0x02];
        assert!(parse_pushes(&script).is_empty());
    }

    #[test]
    fn codesep_none() {
        let script = vec![0x51u8, 0xac];
        assert!(op_codeseparator_positions(&script).is_empty());
    }

    #[test]
    fn codesep_one_opcode() {
        let script = vec![0x51u8, 0xab, 0x51, 0xac];
        assert_eq!(op_codeseparator_positions(&script), vec![1u32]);
    }

    #[test]
    fn codesep_not_counted_inside_push_data() {
        let script = vec![0x03u8, 0xab, 0xab, 0xab, 0xab];
        assert_eq!(op_codeseparator_positions(&script), vec![4u32]);
    }

    #[test]
    fn codesep_two() {
        let script = vec![0xabu8, 0x51, 0xab];
        assert_eq!(op_codeseparator_positions(&script), vec![0u32, 2u32]);
    }

    fn p2pkh_spk() -> Vec<u8> {
        let mut v = vec![0x76u8, 0xa9, 0x14];
        v.extend([0x01u8; 20]);
        v.extend([0x88, 0xac]);
        v
    }

    #[test]
    fn classify_p2pkh() {
        let sig = fake_sig();
        let pk = fake_pk();
        let script_sig = [script_push(&sig), script_push(&pk)].concat();
        let ci = classify_input(&txout(p2pkh_spk()), &txin_legacy(script_sig)).unwrap();
        assert_eq!(ci.sp, SpendType::P2pkh);
        assert_eq!(ci.algo, SigAlgo::Ecdsa);
        assert_eq!(ci.sigs.len(), 1);
        assert_eq!(ci.candidates.len(), 1);
        assert!(ci.skip_reason.is_none());
    }

    #[test]
    fn classify_p2pk() {
        let sig = fake_sig();
        let pk = fake_pk();
        let spk = {
            let mut v = script_push(&pk);
            v.push(0xac);
            v
        };
        let script_sig = script_push(&sig);
        let ci = classify_input(&txout(spk), &txin_legacy(script_sig)).unwrap();
        assert_eq!(ci.sp, SpendType::P2pk);
        assert_eq!(ci.algo, SigAlgo::Ecdsa);
        assert_eq!(ci.sigs.len(), 1);
        assert_eq!(ci.candidates, vec![pk]);
        assert!(ci.skip_reason.is_none());
    }

    #[test]
    fn classify_p2wpkh() {
        let sig = fake_sig();
        let pk = fake_pk();
        let spk = {
            let mut v = vec![0x00u8, 0x14];
            v.extend([0x01u8; 20]);
            v
        };
        let ci = classify_input(&txout(spk), &txin_segwit(&[&sig, &pk])).unwrap();
        assert_eq!(ci.sp, SpendType::P2wpkh);
        assert_eq!(ci.algo, SigAlgo::Ecdsa);
        assert_eq!(ci.sigs.len(), 1);
        assert_eq!(ci.candidates.len(), 1);
        assert!(ci.skip_reason.is_none());
    }

    #[test]
    fn classify_p2wpkh_malformed_witness() {
        let spk = {
            let mut v = vec![0x00u8, 0x14];
            v.extend([0x01u8; 20]);
            v
        };
        let ci = classify_input(&txout(spk), &txin_segwit(&[&[0x01], &[0x02], &[0x03]])).unwrap();
        assert_eq!(ci.sp, SpendType::P2wpkh);
        assert_eq!(ci.skip_reason, Some("malformed_p2wpkh_witness"));
    }

    #[test]
    fn classify_p2wsh() {
        let sig = fake_sig();
        let pk = fake_pk();
        let ws = {
            let mut v = script_push(&pk);
            v.push(0xac);
            v
        };
        let spk = {
            let mut v = vec![0x00u8, 0x20];
            v.extend([0x01u8; 32]);
            v
        };
        let ci = classify_input(&txout(spk), &txin_segwit(&[&[], &sig, &ws])).unwrap();
        assert_eq!(ci.sp, SpendType::P2wsh);
        assert_eq!(ci.algo, SigAlgo::Ecdsa);
        assert_eq!(ci.sigs.len(), 1);
        assert_eq!(ci.candidates.len(), 1);
        assert!(ci.skip_reason.is_none());
    }

    #[test]
    fn classify_p2tr_key_path() {
        let sig = vec![0x01u8; 64];
        let spk = {
            let mut v = vec![0x51u8, 0x20];
            v.extend([0x02u8; 32]);
            v
        };
        let ci = classify_input(&txout(spk.clone()), &txin_segwit(&[&sig])).unwrap();
        assert_eq!(ci.sp, SpendType::TaprootKey);
        assert_eq!(ci.algo, SigAlgo::Schnorr);
        assert_eq!(ci.sigs, vec![sig]);
        assert_eq!(ci.candidates, vec![spk[2..34].to_vec()]);
        assert!(ci.skip_reason.is_none());
    }

    #[test]
    fn classify_p2tr_script_path() {
        let sig = vec![0x01u8; 64];
        let tapscript = {
            let mut v = script_push(&[0x01u8; 32]);
            v.push(0xac);
            v
        };
        let cb = {
            let mut v = vec![0xc0u8];
            v.extend([0x01u8; 32]);
            v
        };
        let spk = {
            let mut v = vec![0x51u8, 0x20];
            v.extend([0x03u8; 32]);
            v
        };
        let ci = classify_input(&txout(spk), &txin_segwit(&[&sig, &tapscript, &cb])).unwrap();
        assert_eq!(ci.sp, SpendType::TaprootScript);
        assert_eq!(ci.algo, SigAlgo::Schnorr);
        assert_eq!(ci.sigs.len(), 1);
        assert!(!ci.candidates.is_empty());
        assert!(ci.skip_reason.is_none());
    }

    #[test]
    fn classify_p2sh_plain() {
        let sig = fake_sig();
        let pk = fake_pk();
        let redeem = {
            let mut v = script_push(&pk);
            v.push(0xac);
            v
        };
        let spk = {
            let mut v = vec![0xa9u8, 0x14];
            v.extend([0x01u8; 20]);
            v.push(0x87);
            v
        };
        let script_sig = [script_push(&sig), script_push(&redeem)].concat();
        let ci = classify_input(&txout(spk), &txin_legacy(script_sig)).unwrap();
        assert_eq!(ci.sp, SpendType::P2sh);
        assert_eq!(ci.algo, SigAlgo::Ecdsa);
        assert_eq!(ci.sigs.len(), 1);
        assert!(!ci.candidates.is_empty());
        assert!(ci.skip_reason.is_none());
    }

    #[test]
    fn classify_p2sh_p2wpkh() {
        let sig = fake_sig();
        let pk = fake_pk();
        let redeem: Vec<u8> = {
            let mut v = vec![0x00u8, 0x14];
            v.extend([0x01u8; 20]);
            v
        };
        let spk = {
            let mut v = vec![0xa9u8, 0x14];
            v.extend([0x01u8; 20]);
            v.push(0x87);
            v
        };
        let script_sig = script_push(&redeem);
        let ci = classify_input(&txout(spk), &txin_with_both(script_sig, &[&sig, &pk])).unwrap();
        assert_eq!(ci.sp, SpendType::P2shP2wpkh);
        assert_eq!(ci.algo, SigAlgo::Ecdsa);
        assert_eq!(ci.sigs.len(), 1);
        assert_eq!(ci.candidates.len(), 1);
        assert!(ci.skip_reason.is_none());
    }

    #[test]
    fn classify_p2sh_p2wsh() {
        let sig = fake_sig();
        let pk = fake_pk();
        let ws = {
            let mut v = script_push(&pk);
            v.push(0xac);
            v
        };
        let redeem: Vec<u8> = {
            let mut v = vec![0x00u8, 0x20];
            v.extend([0x01u8; 32]);
            v
        };
        let spk = {
            let mut v = vec![0xa9u8, 0x14];
            v.extend([0x01u8; 20]);
            v.push(0x87);
            v
        };
        let script_sig = script_push(&redeem);
        let ci =
            classify_input(&txout(spk), &txin_with_both(script_sig, &[&[], &sig, &ws])).unwrap();
        assert_eq!(ci.sp, SpendType::P2shP2wsh);
        assert_eq!(ci.algo, SigAlgo::Ecdsa);
        assert_eq!(ci.sigs.len(), 1);
        assert!(ci.skip_reason.is_none());
    }

    #[test]
    fn classify_bare_multisig() {
        let sig = fake_sig();
        let pk = fake_pk();
        let spk = {
            let mut v = vec![0x51u8];
            v.extend(script_push(&pk));
            v.extend([0x51, 0xae]);
            v
        };
        let script_sig = {
            let mut v = vec![0x00u8];
            v.extend(script_push(&sig));
            v
        };
        let ci = classify_input(&txout(spk), &txin_legacy(script_sig)).unwrap();
        assert_eq!(ci.sp, SpendType::BareMultisig);
        assert_eq!(ci.algo, SigAlgo::Ecdsa);
        assert_eq!(ci.sigs.len(), 1);
        assert_eq!(ci.candidates.len(), 1);
        assert!(ci.skip_reason.is_none());
    }

    #[test]
    fn classify_unknown_with_sigs_returns_some() {
        let sig = fake_sig();
        let spk = vec![0x6au8, 0x01, 0xff];
        let script_sig = script_push(&sig);
        let ci = classify_input(&txout(spk), &txin_legacy(script_sig));
        assert!(ci.is_some());
        let ci = ci.unwrap();
        assert_eq!(ci.sp, SpendType::Unknown);
        assert_eq!(ci.sigs.len(), 1);
    }

    #[test]
    fn classify_unknown_no_sigs_returns_none() {
        let spk = vec![0x6au8, 0x00];
        let script_sig = vec![0x51u8];
        let ci = classify_input(&txout(spk), &txin_legacy(script_sig));
        assert!(ci.is_none());
    }
}
