use std::collections::HashMap;

use biased_nonces_schemas::biased_nonces::v1 as pb;
use curve_ops::eddsa::{self, EddsaCurve};
use curve_ops::Curve;
use hnp::{BiasPosition, BiasType, EcdsaSample, NonceBias, SchnorrSample};
use num_bigint::{BigUint, RandBigInt};
use rand::{Rng, SeedableRng};
use rand_chacha::ChaCha20Rng;

use super::envelope::{self, Algo, Cell, EddsaCell};
use super::error::VerifyCorpusError;
use super::writer::ScenarioFile;
use crate::error::TuneError;
use crate::synth;

fn case_rng(seed: u64, id: &str) -> ChaCha20Rng {
    let mut h = 0xcbf2_9ce4_8422_2325_u64 ^ seed;
    for b in id.as_bytes() {
        h ^= *b as u64;
        h = h.wrapping_mul(0x0000_0100_0000_01b3);
    }
    ChaCha20Rng::seed_from_u64(h)
}

pub fn emit_all(seed: u64) -> Result<Vec<OwnedScenario>, VerifyCorpusError> {
    let success = emit_success(seed)?;
    let failure = emit_failure(seed)?;
    let dup_r = emit_dup_r(seed)?;
    let backfill = emit_backfill(seed)?;
    let threshold_cross = emit_threshold_cross(seed)?;
    let kequald = emit_kequald(seed)?;
    let hequalsd = emit_hequalsd(seed)?;
    let kequalqx = emit_kequalqx(seed)?;
    let kequalqy = emit_kequalqy(seed)?;
    let offset = emit_offset(seed)?;
    Ok(vec![
        OwnedScenario {
            name: "success".into(),
            cases: success,
        },
        OwnedScenario {
            name: "failure".into(),
            cases: failure,
        },
        OwnedScenario {
            name: "dup_r".into(),
            cases: dup_r,
        },
        OwnedScenario {
            name: "backfill".into(),
            cases: backfill,
        },
        OwnedScenario {
            name: "threshold_cross".into(),
            cases: threshold_cross,
        },
        OwnedScenario {
            name: "k_equal_d".into(),
            cases: kequald,
        },
        OwnedScenario {
            name: "nonce_is_hash".into(),
            cases: hequalsd,
        },
        OwnedScenario {
            name: "k_equal_qx".into(),
            cases: kequalqx,
        },
        OwnedScenario {
            name: "k_equal_qy".into(),
            cases: kequalqy,
        },
        OwnedScenario {
            name: "offset".into(),
            cases: offset,
        },
    ])
}

pub struct OwnedScenario {
    pub name: String,
    pub cases: Vec<pb::VerifyCase>,
}

impl OwnedScenario {
    pub fn as_file(&self) -> ScenarioFile<'_> {
        ScenarioFile {
            name: &self.name,
            cases: &self.cases,
        }
    }
}

fn emit_success(seed: u64) -> Result<Vec<pb::VerifyCase>, VerifyCorpusError> {
    let mut cases = Vec::new();
    for cell in envelope::success_cells() {
        cases.push(emit_success_case(&cell, seed)?);
    }
    for cell in envelope::eddsa_success_cells() {
        cases.push(emit_eddsa_success_case(&cell, seed)?);
    }
    Ok(cases)
}

fn emit_success_case(cell: &Cell, seed: u64) -> Result<pb::VerifyCase, VerifyCorpusError> {
    let bias = NonceBias {
        size: cell.bias_size,
        position: cell.bias_position,
        bias_type: cell.bias_type,
    };
    let id = success_id(cell);
    let mut rng = case_rng(seed, &id);
    match cell.algo {
        Algo::Ecdsa => {
            let bundle = synth::synth_ecdsa_bundle(
                cell.curve,
                &bias,
                cell.signature_count as usize,
                &mut rng,
            )?;
            let pubkey_bytes = cell.curve.sec1_compress(&bundle.pubkey);
            let signatures = ecdsa_samples_to_signatures(cell.curve, &bundle.samples);
            let priv_bytes = fixed_width_be(&bundle.private_key, scalar_width(cell.curve));
            Ok(pb::VerifyCase {
                id,
                bundle: Some(pb::Bundle {
                    pubkey: pubkey_bytes.into(),
                    curve: curve_to_proto(cell.curve) as i32,
                    algo: pb::Algo::Ecdsa as i32,
                    source: envelope::SYNTH_SOURCE.to_string(),
                    pubkey_metadata: HashMap::default(),
                    signatures,
                }),
                expected: Some(pb::ExpectedOutcome {
                    terminal_state: pb::KeyState::BrokenHnp as i32,
                    recovered_private_key: priv_bytes.into(),
                }),
                origin: pb::Origin::Synthesised as i32,
                submission_path: pb::SubmissionPath::Grpc as i32,
                tags: success_tags(cell),
            })
        }
        Algo::Schnorr => {
            let normalized = cell.bias_type == BiasType::Zero;
            let bundle = synth::synth_schnorr_bundle(
                cell.curve,
                &bias,
                cell.signature_count as usize,
                normalized,
                &mut rng,
            )?;
            let pubkey_bytes = fixed_width_be(&bundle.pubkey_x, 32);
            let signatures = schnorr_samples_to_signatures(cell.curve, &bundle.samples);
            let priv_bytes = fixed_width_be(&bundle.private_key, scalar_width(cell.curve));
            Ok(pb::VerifyCase {
                id,
                bundle: Some(pb::Bundle {
                    pubkey: pubkey_bytes.into(),
                    curve: curve_to_proto(cell.curve) as i32,
                    algo: pb::Algo::Schnorr as i32,
                    source: envelope::SYNTH_SOURCE.to_string(),
                    pubkey_metadata: HashMap::default(),
                    signatures,
                }),
                expected: Some(pb::ExpectedOutcome {
                    terminal_state: pb::KeyState::BrokenHnp as i32,
                    recovered_private_key: priv_bytes.into(),
                }),
                origin: pb::Origin::Synthesised as i32,
                submission_path: pb::SubmissionPath::Grpc as i32,
                tags: success_tags(cell),
            })
        }
    }
}

fn success_id(cell: &Cell) -> String {
    format!(
        "synth-success-{}-{}-{}-{}-n{}",
        curve_slug(cell.curve),
        algo_slug(cell.algo),
        cell.bias_type.canonical_name(),
        cell.bias_position.canonical_name(),
        cell.signature_count,
    )
}

fn success_tags(cell: &Cell) -> HashMap<String, String> {
    let mut tags = HashMap::new();
    tags.insert("scenario".into(), "success".into());
    tags.insert("curve".into(), cell.curve.canonical_name().to_string());
    tags.insert("algo".into(), algo_slug(cell.algo).into());
    tags.insert(
        "bias_class".into(),
        format!(
            "{}-{}",
            cell.bias_type.canonical_name(),
            cell.bias_position.canonical_name()
        ),
    );
    tags.insert("bias_size".into(), cell.bias_size.to_string());
    tags.insert("signature_count".into(), cell.signature_count.to_string());
    tags
}

fn emit_failure(seed: u64) -> Result<Vec<pb::VerifyCase>, VerifyCorpusError> {
    let mut cases = Vec::new();
    for (curve, algo) in envelope::failure_pairs() {
        cases.push(emit_failure_case(curve, algo, seed)?);
    }
    for curve in envelope::eddsa_failure_curves() {
        cases.push(emit_eddsa_failure_case(curve, seed)?);
    }
    Ok(cases)
}

fn emit_failure_case(
    curve: Curve,
    algo: Algo,
    seed: u64,
) -> Result<pb::VerifyCase, VerifyCorpusError> {
    let bias = NonceBias {
        size: 0,
        position: BiasPosition::Prefix,
        bias_type: BiasType::Zero,
    };
    let id = format!("synth-failure-{}-{}", curve_slug(curve), algo_slug(algo));
    let mut rng = case_rng(seed, &id);
    let mut tags = HashMap::new();
    tags.insert("scenario".into(), "failure".into());
    tags.insert("curve".into(), curve.canonical_name().to_string());
    tags.insert("algo".into(), algo_slug(algo).into());

    let count = 8usize;
    let (pubkey_bytes, signatures) = match algo {
        Algo::Ecdsa => {
            let bundle = synth::synth_ecdsa_bundle(curve, &bias, count, &mut rng)?;
            (
                curve.sec1_compress(&bundle.pubkey),
                ecdsa_samples_to_signatures(curve, &bundle.samples),
            )
        }
        Algo::Schnorr => {
            let bundle = synth::synth_schnorr_bundle(curve, &bias, count, true, &mut rng)?;
            (
                fixed_width_be(&bundle.pubkey_x, 32),
                schnorr_samples_to_signatures(curve, &bundle.samples),
            )
        }
    };

    Ok(pb::VerifyCase {
        id,
        bundle: Some(pb::Bundle {
            pubkey: pubkey_bytes.into(),
            curve: curve_to_proto(curve) as i32,
            algo: match algo {
                Algo::Ecdsa => pb::Algo::Ecdsa as i32,
                Algo::Schnorr => pb::Algo::Schnorr as i32,
            },
            source: envelope::SYNTH_SOURCE.to_string(),
            pubkey_metadata: HashMap::default(),
            signatures,
        }),
        expected: Some(pb::ExpectedOutcome {
            terminal_state: pb::KeyState::Active as i32,
            recovered_private_key: Default::default(),
        }),
        origin: pb::Origin::Synthesised as i32,
        submission_path: pb::SubmissionPath::Grpc as i32,
        tags,
    })
}

fn emit_dup_r(seed: u64) -> Result<Vec<pb::VerifyCase>, VerifyCorpusError> {
    let mut cases = Vec::new();
    for curve in envelope::dup_r_curves() {
        cases.push(emit_dup_r_case(curve, seed)?);
    }
    for curve in envelope::eddsa_dup_nonce_curves() {
        cases.push(emit_eddsa_dup_nonce_case(curve, seed)?);
    }
    Ok(cases)
}

fn emit_dup_r_case(curve: Curve, seed: u64) -> Result<pb::VerifyCase, VerifyCorpusError> {
    let id = format!("synth-dup-r-{}", curve_slug(curve));
    let mut rng = case_rng(seed, &id);
    let n = curve.order();
    let d = rng.gen_biguint_range(&BigUint::from(1u32), &n);
    let k = rng.gen_biguint_range(&BigUint::from(1u32), &n);

    let pubkey_point = curve.scalar_mul_generator(&d);
    let pubkey_bytes = curve.sec1_compress(&pubkey_point);
    let priv_bytes = fixed_width_be(&d, scalar_width(curve));

    let (h1, r1, s1) = ecdsa_sign(curve, &n, &k, &d, &mut rng);
    let mut h2;
    let mut s2;
    loop {
        let candidate = rng.gen_biguint_range(&BigUint::from(1u32), &n);
        if candidate != h1 {
            h2 = candidate;
            let k_inv = k.modpow(&(&n - 2u32), &n);
            s2 = (&k_inv * ((&h2 + &d * &r1) % &n)) % &n;
            if s2 != BigUint::ZERO {
                break;
            }
        }
    }
    let sample_a = EcdsaSample {
        h: h1,
        r: r1.clone(),
        s: s1,
    };
    let sample_b = EcdsaSample {
        h: h2,
        r: r1,
        s: s2,
    };
    let signatures = ecdsa_samples_to_signatures(curve, &[sample_a, sample_b]);

    let mut tags = HashMap::new();
    tags.insert("scenario".into(), "dup_r".into());
    tags.insert("curve".into(), curve.canonical_name().to_string());
    tags.insert("algo".into(), "ecdsa".into());

    Ok(pb::VerifyCase {
        id,
        bundle: Some(pb::Bundle {
            pubkey: pubkey_bytes.into(),
            curve: curve_to_proto(curve) as i32,
            algo: pb::Algo::Ecdsa as i32,
            source: envelope::SYNTH_SOURCE.to_string(),
            pubkey_metadata: HashMap::default(),
            signatures,
        }),
        expected: Some(pb::ExpectedOutcome {
            terminal_state: pb::KeyState::BrokenDupnonce as i32,
            recovered_private_key: priv_bytes.into(),
        }),
        origin: pb::Origin::Synthesised as i32,
        submission_path: pb::SubmissionPath::Grpc as i32,
        tags,
    })
}

fn emit_kequald(seed: u64) -> Result<Vec<pb::VerifyCase>, VerifyCorpusError> {
    let mut cases = Vec::new();
    for curve in envelope::dup_r_curves() {
        cases.push(emit_kequald_case(curve, seed)?);
    }
    for curve in envelope::eddsa_dup_nonce_curves() {
        cases.push(emit_eddsa_kequald_case(curve, seed)?);
    }
    Ok(cases)
}

fn emit_kequald_case(curve: Curve, seed: u64) -> Result<pb::VerifyCase, VerifyCorpusError> {
    let id = format!("synth-k-equal-d-{}", curve_slug(curve));
    let mut rng = case_rng(seed, &id);
    let n = curve.order();
    let d = rng.gen_biguint_range(&BigUint::from(1u32), &n);

    let pubkey_point = curve.scalar_mul_generator(&d);
    let pubkey_bytes = curve.sec1_compress(&pubkey_point);
    let priv_bytes = fixed_width_be(&d, scalar_width(curve));

    let (h, r, s) = ecdsa_sign(curve, &n, &d, &d, &mut rng);
    let signatures = ecdsa_samples_to_signatures(curve, &[EcdsaSample { h, r, s }]);

    let mut tags = HashMap::new();
    tags.insert("scenario".into(), "k_equal_d".into());
    tags.insert("curve".into(), curve.canonical_name().to_string());
    tags.insert("algo".into(), "ecdsa".into());

    Ok(pb::VerifyCase {
        id,
        bundle: Some(pb::Bundle {
            pubkey: pubkey_bytes.into(),
            curve: curve_to_proto(curve) as i32,
            algo: pb::Algo::Ecdsa as i32,
            source: envelope::SYNTH_SOURCE.to_string(),
            pubkey_metadata: HashMap::default(),
            signatures,
        }),
        expected: Some(pb::ExpectedOutcome {
            terminal_state: pb::KeyState::BrokenKequald as i32,
            recovered_private_key: priv_bytes.into(),
        }),
        origin: pb::Origin::Synthesised as i32,
        submission_path: pb::SubmissionPath::Grpc as i32,
        tags,
    })
}

fn emit_hequalsd(seed: u64) -> Result<Vec<pb::VerifyCase>, VerifyCorpusError> {
    let mut cases = Vec::new();
    for curve in envelope::dup_r_curves() {
        cases.push(emit_hequalsd_case(curve, seed)?);
    }
    for curve in envelope::eddsa_dup_nonce_curves() {
        cases.push(emit_eddsa_hequalsd_case(curve, seed)?);
    }
    Ok(cases)
}

fn emit_hequalsd_case(curve: Curve, seed: u64) -> Result<pb::VerifyCase, VerifyCorpusError> {
    let id = format!("synth-k-equal-h-{}", curve_slug(curve));
    let mut rng = case_rng(seed, &id);
    let n = curve.order();
    let d = rng.gen_biguint_range(&BigUint::from(1u32), &n);
    let h = rng.gen_biguint_range(&BigUint::from(1u32), &n);

    let pubkey_point = curve.scalar_mul_generator(&d);
    let pubkey_bytes = curve.sec1_compress(&pubkey_point);
    let priv_bytes = fixed_width_be(&d, scalar_width(curve));

    let r = match curve.scalar_mul_generator(&h) {
        curve_ops::AffinePoint::Affine { x, .. } => x % &n,
        curve_ops::AffinePoint::Infinity => panic!("h in [1, n) cannot give the identity"),
    };
    let h_inv = h.modpow(&(&n - 2u32), &n);
    let s = (&h_inv * ((&h + &d * &r) % &n)) % &n;
    let signatures = ecdsa_samples_to_signatures(curve, &[EcdsaSample { h: h.clone(), r, s }]);

    let mut tags = HashMap::new();
    tags.insert("scenario".into(), "nonce_is_hash".into());
    tags.insert("curve".into(), curve.canonical_name().to_string());
    tags.insert("algo".into(), "ecdsa".into());

    Ok(pb::VerifyCase {
        id,
        bundle: Some(pb::Bundle {
            pubkey: pubkey_bytes.into(),
            curve: curve_to_proto(curve) as i32,
            algo: pb::Algo::Ecdsa as i32,
            source: envelope::SYNTH_SOURCE.to_string(),
            pubkey_metadata: HashMap::default(),
            signatures,
        }),
        expected: Some(pb::ExpectedOutcome {
            terminal_state: pb::KeyState::BrokenNonceIsHash as i32,
            recovered_private_key: priv_bytes.into(),
        }),
        origin: pb::Origin::Synthesised as i32,
        submission_path: pb::SubmissionPath::Grpc as i32,
        tags,
    })
}

fn emit_kequalqx(seed: u64) -> Result<Vec<pb::VerifyCase>, VerifyCorpusError> {
    let mut cases = Vec::new();
    for curve in envelope::dup_r_curves() {
        cases.push(emit_kequalq_case(
            curve,
            seed,
            true,
            "k-equal-qx",
            "k_equal_qx",
            pb::KeyState::BrokenKequalqx,
        )?);
    }
    Ok(cases)
}

fn emit_kequalqy(seed: u64) -> Result<Vec<pb::VerifyCase>, VerifyCorpusError> {
    let mut cases = Vec::new();
    for curve in envelope::dup_r_curves() {
        cases.push(emit_kequalq_case(
            curve,
            seed,
            false,
            "k-equal-qy",
            "k_equal_qy",
            pb::KeyState::BrokenKequalqy,
        )?);
    }
    Ok(cases)
}

fn emit_kequalq_case(
    curve: Curve,
    seed: u64,
    use_x: bool,
    id_slug: &str,
    scenario: &str,
    terminal: pb::KeyState,
) -> Result<pb::VerifyCase, VerifyCorpusError> {
    let id = format!("synth-{}-{}", id_slug, curve_slug(curve));
    let mut rng = case_rng(seed, &id);
    let n = curve.order();
    let d = rng.gen_biguint_range(&BigUint::from(1u32), &n);

    let pubkey_point = curve.scalar_mul_generator(&d);
    let coord = match &pubkey_point {
        curve_ops::AffinePoint::Affine { x, y } => (if use_x { x } else { y }) % &n,
        curve_ops::AffinePoint::Infinity => panic!("d in [1, n) cannot give the identity"),
    };
    let pubkey_bytes = curve.sec1_compress(&pubkey_point);
    let priv_bytes = fixed_width_be(&d, scalar_width(curve));

    let (h, r, s) = ecdsa_sign(curve, &n, &coord, &d, &mut rng);
    let signatures = ecdsa_samples_to_signatures(curve, &[EcdsaSample { h, r, s }]);

    let mut tags = HashMap::new();
    tags.insert("scenario".into(), scenario.to_string());
    tags.insert("curve".into(), curve.canonical_name().to_string());
    tags.insert("algo".into(), "ecdsa".into());

    Ok(pb::VerifyCase {
        id,
        bundle: Some(pb::Bundle {
            pubkey: pubkey_bytes.into(),
            curve: curve_to_proto(curve) as i32,
            algo: pb::Algo::Ecdsa as i32,
            source: envelope::SYNTH_SOURCE.to_string(),
            pubkey_metadata: HashMap::default(),
            signatures,
        }),
        expected: Some(pb::ExpectedOutcome {
            terminal_state: terminal as i32,
            recovered_private_key: priv_bytes.into(),
        }),
        origin: pb::Origin::Synthesised as i32,
        submission_path: pb::SubmissionPath::Grpc as i32,
        tags,
    })
}

fn emit_offset(seed: u64) -> Result<Vec<pb::VerifyCase>, VerifyCorpusError> {
    let curve = Curve::Secp256k1;
    let offset = 64u32;
    let bias_size = 128u32;
    let count = 8usize;
    let mut cases = vec![
        emit_offset_case(curve, BiasType::Zero, offset, bias_size, count, seed)?,
        emit_offset_case(curve, BiasType::Common, offset, bias_size, count, seed)?,
        emit_schnorr_offset_case(curve, BiasType::Zero, offset, bias_size, count, seed)?,
        emit_schnorr_offset_case(curve, BiasType::Common, offset, bias_size, count, seed)?,
    ];
    for &eddsa_curve in &[EddsaCurve::Ed25519, EddsaCurve::Ed448] {
        let eoffset = 48u32;
        let ebias = envelope::eddsa_nbits_for(eddsa_curve) - 96;
        cases.push(emit_eddsa_offset_case(
            eddsa_curve,
            BiasType::Zero,
            eoffset,
            ebias,
            count,
            seed,
        )?);
        cases.push(emit_eddsa_offset_case(
            eddsa_curve,
            BiasType::Common,
            eoffset,
            ebias,
            count,
            seed,
        )?);
    }
    Ok(cases)
}

fn emit_offset_case(
    curve: Curve,
    bias_type: BiasType,
    offset: u32,
    bias_size: u32,
    count: usize,
    seed: u64,
) -> Result<pb::VerifyCase, VerifyCorpusError> {
    let bias_class = format!("{}-offset", bias_type.canonical_name());
    let id = format!(
        "synth-offset-{}-ecdsa-{}-o{}-n{}",
        curve_slug(curve),
        bias_class,
        offset,
        count,
    );
    let mut rng = case_rng(seed, &id);
    let bundle = match bias_type {
        BiasType::Zero => {
            synth::synth_ecdsa_offset_bundle(curve, offset, bias_size, count, &mut rng)?
        }
        BiasType::Common => {
            synth::synth_ecdsa_offset_common_bundle(curve, offset, bias_size, count, &mut rng)?
        }
    };
    let pubkey_bytes = curve.sec1_compress(&bundle.pubkey);
    let signatures = ecdsa_samples_to_signatures(curve, &bundle.samples);
    let priv_bytes = fixed_width_be(&bundle.private_key, scalar_width(curve));

    let mut tags = HashMap::new();
    tags.insert("scenario".into(), "offset".into());
    tags.insert("curve".into(), curve.canonical_name().to_string());
    tags.insert("algo".into(), "ecdsa".into());
    tags.insert("bias_class".into(), bias_class.clone());
    tags.insert("bias_offset".into(), offset.to_string());
    tags.insert("bias_size".into(), bias_size.to_string());
    tags.insert("signature_count".into(), count.to_string());

    Ok(pb::VerifyCase {
        id,
        bundle: Some(pb::Bundle {
            pubkey: pubkey_bytes.into(),
            curve: curve_to_proto(curve) as i32,
            algo: pb::Algo::Ecdsa as i32,
            source: envelope::SYNTH_SOURCE.to_string(),
            pubkey_metadata: HashMap::default(),
            signatures,
        }),
        expected: Some(pb::ExpectedOutcome {
            terminal_state: pb::KeyState::BrokenHnp as i32,
            recovered_private_key: priv_bytes.into(),
        }),
        origin: pb::Origin::Synthesised as i32,
        submission_path: pb::SubmissionPath::Grpc as i32,
        tags,
    })
}

fn emit_schnorr_offset_case(
    curve: Curve,
    bias_type: BiasType,
    offset: u32,
    bias_size: u32,
    count: usize,
    seed: u64,
) -> Result<pb::VerifyCase, VerifyCorpusError> {
    let bias_class = format!("{}-offset", bias_type.canonical_name());
    let id = format!(
        "synth-offset-{}-schnorr-{}-o{}-n{}",
        curve_slug(curve),
        bias_class,
        offset,
        count,
    );
    let mut rng = case_rng(seed, &id);
    let bundle = match bias_type {
        BiasType::Zero => {
            synth::synth_schnorr_offset_bundle(curve, offset, bias_size, count, &mut rng)?
        }
        BiasType::Common => {
            synth::synth_schnorr_offset_common_bundle(curve, offset, bias_size, count, &mut rng)?
        }
    };
    let pubkey_bytes = fixed_width_be(&bundle.pubkey_x, 32);
    let signatures = schnorr_samples_to_signatures(curve, &bundle.samples);
    let priv_bytes = fixed_width_be(&bundle.private_key, scalar_width(curve));

    let mut tags = HashMap::new();
    tags.insert("scenario".into(), "offset".into());
    tags.insert("curve".into(), curve.canonical_name().to_string());
    tags.insert("algo".into(), "schnorr".into());
    tags.insert("bias_class".into(), bias_class.clone());
    tags.insert("bias_offset".into(), offset.to_string());
    tags.insert("bias_size".into(), bias_size.to_string());
    tags.insert("signature_count".into(), count.to_string());

    Ok(pb::VerifyCase {
        id,
        bundle: Some(pb::Bundle {
            pubkey: pubkey_bytes.into(),
            curve: curve_to_proto(curve) as i32,
            algo: pb::Algo::Schnorr as i32,
            source: envelope::SYNTH_SOURCE.to_string(),
            pubkey_metadata: HashMap::default(),
            signatures,
        }),
        expected: Some(pb::ExpectedOutcome {
            terminal_state: pb::KeyState::BrokenHnp as i32,
            recovered_private_key: priv_bytes.into(),
        }),
        origin: pb::Origin::Synthesised as i32,
        submission_path: pb::SubmissionPath::Grpc as i32,
        tags,
    })
}

fn ecdsa_sign<R: Rng>(
    curve: Curve,
    n: &BigUint,
    k: &BigUint,
    d: &BigUint,
    rng: &mut R,
) -> (BigUint, BigUint, BigUint) {
    let r = match curve.scalar_mul_generator(k) {
        curve_ops::AffinePoint::Affine { x, .. } => x % n,
        curve_ops::AffinePoint::Infinity => panic!("k chosen in [1, n) cannot give the identity"),
    };
    let k_inv = k.modpow(&(n - 2u32), n);
    loop {
        let h = rng.gen_biguint_range(&BigUint::from(1u32), n);
        let s = (&k_inv * ((&h + d * &r) % n)) % n;
        if s != BigUint::ZERO {
            return (h, r, s);
        }
    }
}

fn emit_backfill(seed: u64) -> Result<Vec<pb::VerifyCase>, VerifyCorpusError> {
    let curve = Curve::Secp256k1;
    let bias = NonceBias {
        size: envelope::nbits_for(curve) - 24,
        position: BiasPosition::Prefix,
        bias_type: BiasType::Zero,
    };
    let id = "synth-backfill-secp256k1-ecdsa-zero-prefix-n4".to_string();
    let mut rng = case_rng(seed, &id);
    let bundle = synth::synth_ecdsa_bundle(curve, &bias, 4, &mut rng)?;
    let pubkey_bytes = curve.sec1_compress(&bundle.pubkey);
    let signatures = ecdsa_samples_to_signatures(curve, &bundle.samples);
    let priv_bytes = fixed_width_be(&bundle.private_key, scalar_width(curve));

    let mut tags = HashMap::new();
    tags.insert("scenario".into(), "backfill".into());
    tags.insert("curve".into(), curve.canonical_name().to_string());
    tags.insert("algo".into(), "ecdsa".into());

    Ok(vec![pb::VerifyCase {
        id,
        bundle: Some(pb::Bundle {
            pubkey: pubkey_bytes.into(),
            curve: curve_to_proto(curve) as i32,
            algo: pb::Algo::Ecdsa as i32,
            source: envelope::BACKFILL_SOURCE.to_string(),
            pubkey_metadata: HashMap::default(),
            signatures,
        }),
        expected: Some(pb::ExpectedOutcome {
            terminal_state: pb::KeyState::BrokenHnp as i32,
            recovered_private_key: priv_bytes.into(),
        }),
        origin: pb::Origin::Synthesised as i32,
        submission_path: pb::SubmissionPath::Backfill as i32,
        tags,
    }])
}

fn emit_threshold_cross(seed: u64) -> Result<Vec<pb::VerifyCase>, VerifyCorpusError> {
    let curve = Curve::Secp256k1;
    let (_low, high) = envelope::threshold_cross_pair();
    let bias = NonceBias {
        size: envelope::nbits_for(curve) - 24,
        position: BiasPosition::Prefix,
        bias_type: BiasType::Zero,
    };
    let id = format!("synth-threshold-cross-secp256k1-ecdsa-zero-prefix-n{high}");
    let mut rng = case_rng(seed, &id);
    let bundle = synth::synth_ecdsa_bundle(curve, &bias, high as usize, &mut rng)?;
    let pubkey_bytes = curve.sec1_compress(&bundle.pubkey);
    let signatures = ecdsa_samples_to_signatures(curve, &bundle.samples);
    let priv_bytes = fixed_width_be(&bundle.private_key, scalar_width(curve));

    let mut tags = HashMap::new();
    tags.insert("scenario".into(), "threshold_cross".into());
    tags.insert("curve".into(), curve.canonical_name().to_string());
    tags.insert("algo".into(), "ecdsa".into());
    tags.insert("signature_count".into(), high.to_string());

    Ok(vec![pb::VerifyCase {
        id,
        bundle: Some(pb::Bundle {
            pubkey: pubkey_bytes.into(),
            curve: curve_to_proto(curve) as i32,
            algo: pb::Algo::Ecdsa as i32,
            source: envelope::SYNTH_SOURCE.to_string(),
            pubkey_metadata: HashMap::default(),
            signatures,
        }),
        expected: Some(pb::ExpectedOutcome {
            terminal_state: pb::KeyState::BrokenHnp as i32,
            recovered_private_key: priv_bytes.into(),
        }),
        origin: pb::Origin::Synthesised as i32,
        submission_path: pb::SubmissionPath::Grpc as i32,
        tags,
    }])
}

fn emit_eddsa_success_case(
    cell: &EddsaCell,
    seed: u64,
) -> Result<pb::VerifyCase, VerifyCorpusError> {
    let bias = NonceBias {
        size: cell.bias_size,
        position: cell.bias_position,
        bias_type: cell.bias_type,
    };
    let id = eddsa_success_id(cell);
    let mut rng = case_rng(seed, &id);
    let bundle =
        synth::synth_eddsa_bundle(cell.curve, &bias, cell.signature_count as usize, &mut rng)?;
    let signatures = eddsa_bundle_to_signatures(cell.curve, &bundle, &id)?;
    Ok(pb::VerifyCase {
        id,
        bundle: Some(eddsa_pb_bundle(cell.curve, &bundle.pubkey_enc, signatures)),
        expected: Some(pb::ExpectedOutcome {
            terminal_state: pb::KeyState::BrokenHnp as i32,
            recovered_private_key: fixed_width_be(&bundle.secret_scalar, cell.curve.encoding_len())
                .into(),
        }),
        origin: pb::Origin::Synthesised as i32,
        submission_path: pb::SubmissionPath::Grpc as i32,
        tags: eddsa_success_tags(cell),
    })
}

fn eddsa_success_id(cell: &EddsaCell) -> String {
    format!(
        "synth-success-{}-eddsa-{}-{}-n{}",
        cell.curve.canonical_name(),
        cell.bias_type.canonical_name(),
        cell.bias_position.canonical_name(),
        cell.signature_count,
    )
}

fn eddsa_success_tags(cell: &EddsaCell) -> HashMap<String, String> {
    let mut tags = HashMap::new();
    tags.insert("scenario".into(), "success".into());
    tags.insert("curve".into(), cell.curve.canonical_name().to_string());
    tags.insert("algo".into(), "eddsa".into());
    tags.insert(
        "bias_class".into(),
        format!(
            "{}-{}",
            cell.bias_type.canonical_name(),
            cell.bias_position.canonical_name()
        ),
    );
    tags.insert("bias_size".into(), cell.bias_size.to_string());
    tags.insert("signature_count".into(), cell.signature_count.to_string());
    tags
}

fn emit_eddsa_failure_case(
    curve: EddsaCurve,
    seed: u64,
) -> Result<pb::VerifyCase, VerifyCorpusError> {
    let id = format!("synth-failure-{}-eddsa", curve.canonical_name());
    let mut rng = case_rng(seed, &id);
    let bundle = synth::synth_eddsa_unbiased_bundle(curve, 8, &mut rng)?;
    let mut tags = HashMap::new();
    tags.insert("scenario".into(), "failure".into());
    tags.insert("curve".into(), curve.canonical_name().to_string());
    tags.insert("algo".into(), "eddsa".into());
    let signatures = eddsa_bundle_to_signatures(curve, &bundle, &id)?;
    Ok(pb::VerifyCase {
        id,
        bundle: Some(eddsa_pb_bundle(curve, &bundle.pubkey_enc, signatures)),
        expected: Some(pb::ExpectedOutcome {
            terminal_state: pb::KeyState::Active as i32,
            recovered_private_key: Default::default(),
        }),
        origin: pb::Origin::Synthesised as i32,
        submission_path: pb::SubmissionPath::Grpc as i32,
        tags,
    })
}

fn emit_eddsa_offset_case(
    curve: EddsaCurve,
    bias_type: BiasType,
    offset: u32,
    bias_size: u32,
    count: usize,
    seed: u64,
) -> Result<pb::VerifyCase, VerifyCorpusError> {
    let bias_class = format!("{}-offset", bias_type.canonical_name());
    let id = format!(
        "synth-offset-{}-eddsa-{}-o{}-n{}",
        curve.canonical_name(),
        bias_class,
        offset,
        count,
    );
    let mut rng = case_rng(seed, &id);
    let bundle = match bias_type {
        BiasType::Zero => {
            synth::synth_eddsa_offset_bundle(curve, offset, bias_size, count, &mut rng)?
        }
        BiasType::Common => {
            synth::synth_eddsa_offset_common_bundle(curve, offset, bias_size, count, &mut rng)?
        }
    };
    let mut tags = HashMap::new();
    tags.insert("scenario".into(), "offset".into());
    tags.insert("curve".into(), curve.canonical_name().to_string());
    tags.insert("algo".into(), "eddsa".into());
    tags.insert("bias_class".into(), bias_class.clone());
    tags.insert("bias_offset".into(), offset.to_string());
    tags.insert("bias_size".into(), bias_size.to_string());
    tags.insert("signature_count".into(), count.to_string());
    let signatures = eddsa_bundle_to_signatures(curve, &bundle, &id)?;
    Ok(pb::VerifyCase {
        id,
        bundle: Some(eddsa_pb_bundle(curve, &bundle.pubkey_enc, signatures)),
        expected: Some(pb::ExpectedOutcome {
            terminal_state: pb::KeyState::BrokenHnp as i32,
            recovered_private_key: fixed_width_be(&bundle.secret_scalar, curve.encoding_len())
                .into(),
        }),
        origin: pb::Origin::Synthesised as i32,
        submission_path: pb::SubmissionPath::Grpc as i32,
        tags,
    })
}

fn emit_eddsa_dup_nonce_case(
    curve: EddsaCurve,
    seed: u64,
) -> Result<pb::VerifyCase, VerifyCorpusError> {
    let id = format!("synth-dup-nonce-{}-eddsa", curve.canonical_name());
    let mut rng = case_rng(seed, &id);
    let l = curve.order();
    let a = rng.gen_biguint_range(&BigUint::from(1u32), &l);
    let k = rng.gen_biguint_range(&BigUint::from(1u32), &l);
    let a_enc = eddsa::scalar_mul_base_encoded(curve, &a);
    let signatures = vec![
        eddsa_signature(curve, &l, &a_enc, &a, &k, b"verify-eddsa-dup-1")?,
        eddsa_signature(curve, &l, &a_enc, &a, &k, b"verify-eddsa-dup-2")?,
    ];
    assert_ne!(
        signatures[0].msg_hash, signatures[1].msg_hash,
        "distinct messages must yield distinct challenges"
    );
    let mut tags = HashMap::new();
    tags.insert("scenario".into(), "dup_r".into());
    tags.insert("curve".into(), curve.canonical_name().to_string());
    tags.insert("algo".into(), "eddsa".into());
    Ok(pb::VerifyCase {
        id,
        bundle: Some(eddsa_pb_bundle(curve, &a_enc, signatures)),
        expected: Some(pb::ExpectedOutcome {
            terminal_state: pb::KeyState::BrokenDupnonce as i32,
            recovered_private_key: fixed_width_be(&a, curve.encoding_len()).into(),
        }),
        origin: pb::Origin::Synthesised as i32,
        submission_path: pb::SubmissionPath::Grpc as i32,
        tags,
    })
}

fn emit_eddsa_kequald_case(
    curve: EddsaCurve,
    seed: u64,
) -> Result<pb::VerifyCase, VerifyCorpusError> {
    let id = format!("synth-k-equal-d-{}-eddsa", curve.canonical_name());
    let mut rng = case_rng(seed, &id);
    let l = curve.order();
    let a = rng.gen_biguint_range(&BigUint::from(1u32), &l);
    let a_enc = eddsa::scalar_mul_base_encoded(curve, &a);
    let signatures = vec![eddsa_signature(
        curve,
        &l,
        &a_enc,
        &a,
        &a,
        b"verify-eddsa-kequald",
    )?];
    let mut tags = HashMap::new();
    tags.insert("scenario".into(), "k_equal_d".into());
    tags.insert("curve".into(), curve.canonical_name().to_string());
    tags.insert("algo".into(), "eddsa".into());
    Ok(pb::VerifyCase {
        id,
        bundle: Some(eddsa_pb_bundle(curve, &a_enc, signatures)),
        expected: Some(pb::ExpectedOutcome {
            terminal_state: pb::KeyState::BrokenKequald as i32,
            recovered_private_key: fixed_width_be(&a, curve.encoding_len()).into(),
        }),
        origin: pb::Origin::Synthesised as i32,
        submission_path: pb::SubmissionPath::Grpc as i32,
        tags,
    })
}

fn emit_eddsa_hequalsd_case(
    curve: EddsaCurve,
    seed: u64,
) -> Result<pb::VerifyCase, VerifyCorpusError> {
    let id = format!("synth-k-equal-h-{}-eddsa", curve.canonical_name());
    let mut rng = case_rng(seed, &id);
    let l = curve.order();
    let a = rng.gen_biguint_range(&BigUint::from(1u32), &l);
    let msg = b"verify-eddsa-k-equal-h";
    let cand = eddsa::dropped_prefix_nonce(curve, msg);
    if cand == BigUint::ZERO || cand == a {
        return Err(VerifyCorpusError::Synth(TuneError::DegenerateSignature));
    }
    let a_enc = eddsa::scalar_mul_base_encoded(curve, &a);
    let signatures = vec![eddsa_signature(curve, &l, &a_enc, &a, &cand, msg)?];
    let mut tags = HashMap::new();
    tags.insert("scenario".into(), "nonce_is_hash".into());
    tags.insert("curve".into(), curve.canonical_name().to_string());
    tags.insert("algo".into(), "eddsa".into());
    Ok(pb::VerifyCase {
        id,
        bundle: Some(eddsa_pb_bundle(curve, &a_enc, signatures)),
        expected: Some(pb::ExpectedOutcome {
            terminal_state: pb::KeyState::BrokenNonceIsHash as i32,
            recovered_private_key: fixed_width_be(&a, curve.encoding_len()).into(),
        }),
        origin: pb::Origin::Synthesised as i32,
        submission_path: pb::SubmissionPath::Grpc as i32,
        tags,
    })
}

fn eddsa_bundle_to_signatures(
    curve: EddsaCurve,
    bundle: &synth::EddsaBundle,
    id: &str,
) -> Result<Vec<pb::Signature>, VerifyCorpusError> {
    let l = curve.order();
    bundle
        .nonces
        .iter()
        .enumerate()
        .map(|(i, k)| {
            let msg = format!("{id}/sig{i}");
            eddsa_signature(
                curve,
                &l,
                &bundle.pubkey_enc,
                &bundle.secret_scalar,
                k,
                msg.as_bytes(),
            )
        })
        .collect()
}

fn eddsa_signature(
    curve: EddsaCurve,
    l: &BigUint,
    a_enc: &[u8],
    a: &BigUint,
    k: &BigUint,
    msg: &[u8],
) -> Result<pb::Signature, VerifyCorpusError> {
    let r_enc = eddsa::scalar_mul_base_encoded(curve, k);
    let (e, s) = eddsa_challenge_s(curve, l, &r_enc, a_enc, a, k, msg);
    if s == BigUint::ZERO {
        return Err(VerifyCorpusError::Synth(TuneError::DegenerateSignature));
    }
    let width = curve.encoding_len();
    let mut metadata = HashMap::new();
    metadata.insert("m".to_string(), hex::encode(msg));
    Ok(pb::Signature {
        r: r_enc.into(),
        msg_hash: fixed_width_be(&e, width).into(),
        s: fixed_width_be(&s, width).into(),
        metadata,
        eddsa_nonce_hash: fixed_width_be(&eddsa::dropped_prefix_nonce(curve, msg), width).into(),
    })
}

fn eddsa_challenge_s(
    curve: EddsaCurve,
    l: &BigUint,
    r_enc: &[u8],
    a_enc: &[u8],
    a: &BigUint,
    k: &BigUint,
    msg: &[u8],
) -> (BigUint, BigUint) {
    let e = eddsa::challenge(curve, r_enc, a_enc, msg);
    let s = (k + (&e * a) % l) % l;
    (e, s)
}

fn eddsa_pb_bundle(curve: EddsaCurve, pubkey: &[u8], signatures: Vec<pb::Signature>) -> pb::Bundle {
    pb::Bundle {
        pubkey: pubkey.to_vec().into(),
        curve: curve_to_proto_eddsa(curve) as i32,
        algo: pb::Algo::Eddsa as i32,
        source: envelope::SYNTH_SOURCE.to_string(),
        pubkey_metadata: HashMap::default(),
        signatures,
    }
}

fn curve_to_proto_eddsa(curve: EddsaCurve) -> pb::Curve {
    match curve {
        EddsaCurve::Ed25519 => pb::Curve::Edwards25519,
        EddsaCurve::Ed448 => pb::Curve::Edwards448,
    }
}

fn ecdsa_samples_to_signatures(curve: Curve, samples: &[EcdsaSample]) -> Vec<pb::Signature> {
    let width = scalar_width(curve);
    samples
        .iter()
        .map(|s| pb::Signature {
            msg_hash: fixed_width_be(&s.h, width).into(),
            r: fixed_width_be(&s.r, width).into(),
            s: fixed_width_be(&s.s, width).into(),
            metadata: HashMap::default(),
            eddsa_nonce_hash: Default::default(),
        })
        .collect()
}

fn schnorr_samples_to_signatures(curve: Curve, samples: &[SchnorrSample]) -> Vec<pb::Signature> {
    let width = scalar_width(curve);
    samples
        .iter()
        .map(|s| pb::Signature {
            msg_hash: fixed_width_be(&s.h, width).into(),
            r: fixed_width_be(&s.r, width).into(),
            s: fixed_width_be(&s.s, width).into(),
            metadata: HashMap::default(),
            eddsa_nonce_hash: Default::default(),
        })
        .collect()
}

fn scalar_width(curve: Curve) -> usize {
    let bits = envelope::nbits_for(curve);
    bits.div_ceil(8) as usize
}

fn fixed_width_be(value: &BigUint, width: usize) -> Vec<u8> {
    let mut bytes = value.to_bytes_be();
    if bytes.len() == width {
        return bytes;
    }
    if bytes.len() < width {
        let mut padded = vec![0u8; width - bytes.len()];
        padded.append(&mut bytes);
        return padded;
    }
    panic!(
        "fixed_width_be: value {} bytes exceeds curve width {}",
        bytes.len(),
        width
    );
}

fn curve_to_proto(curve: Curve) -> pb::Curve {
    match curve {
        Curve::Secp256k1 => pb::Curve::Secp256k1,
        Curve::Secp256r1 => pb::Curve::Secp256r1,
        Curve::Secp384r1 => pb::Curve::Secp384r1,
        Curve::Secp521r1 => pb::Curve::Secp521r1,
        Curve::BrainpoolP256r1 => pb::Curve::Brainpoolp256r1,
        Curve::BrainpoolP384r1 => pb::Curve::Brainpoolp384r1,
        Curve::BrainpoolP512r1 => pb::Curve::Brainpoolp512r1,
    }
}

fn curve_slug(curve: Curve) -> &'static str {
    match curve {
        Curve::Secp256k1 => "secp256k1",
        Curve::Secp256r1 => "secp256r1",
        Curve::Secp384r1 => "secp384r1",
        Curve::Secp521r1 => "secp521r1",
        Curve::BrainpoolP256r1 => "brainpoolP256r1",
        Curve::BrainpoolP384r1 => "brainpoolP384r1",
        Curve::BrainpoolP512r1 => "brainpoolP512r1",
    }
}

fn algo_slug(algo: Algo) -> &'static str {
    match algo {
        Algo::Ecdsa => "ecdsa",
        Algo::Schnorr => "schnorr",
    }
}
