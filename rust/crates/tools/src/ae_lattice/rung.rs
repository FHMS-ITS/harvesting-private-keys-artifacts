use std::time::Instant;

use biased_nonces_schemas::biased_nonces::v1 as pb;
use curve_ops::eddsa::EddsaCurve;
use curve_ops::Curve;
use hnp::{BiasPosition, BiasType, NonceBias, POSITION_OFFSET_BASE};
use num_bigint::BigUint;
use rand::SeedableRng;
use rand_chacha::ChaCha20Rng;
use serde::Serialize;

use super::{to_json, write_text, AeError, AeRungArgs};
use crate::measure::cells::{feasible, Config, MeasureCell};
use crate::synth::{
    canonicalise_low_s, synth_ecdsa_bundle, synth_ecdsa_offset_bundle,
    synth_ecdsa_offset_common_bundle, synth_eddsa_bundle, synth_eddsa_offset_bundle,
    synth_eddsa_offset_common_bundle, synth_schnorr_bundle, synth_schnorr_offset_bundle,
    synth_schnorr_offset_common_bundle,
};

pub const RUNG_SCHEMA: &str = "bn.ae.e3-rung/v1";

const TRIAL_MIX: u64 = 0x9E37_79B9_7F4A_7C15;

#[derive(Clone, Copy, Debug)]
enum RungCurve {
    Weierstrass(Curve),
    Eddsa(EddsaCurve),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum RungAlgo {
    Ecdsa,
    Schnorr,
    Eddsa,
}

fn parse_curve(name: &str) -> Result<RungCurve, AeError> {
    match name {
        "EDWARDS25519" => Ok(RungCurve::Eddsa(EddsaCurve::Ed25519)),
        "EDWARDS448" => Ok(RungCurve::Eddsa(EddsaCurve::Ed448)),
        other => match Curve::from_canonical_name(other) {
            Some(
                c @ (Curve::Secp256k1 | Curve::Secp256r1 | Curve::Secp384r1 | Curve::Secp521r1),
            ) => Ok(RungCurve::Weierstrass(c)),
            _ => Err(AeError::Rung(format!("unsupported --curve {other:?}"))),
        },
    }
}

fn parse_algo(name: &str) -> Result<RungAlgo, AeError> {
    match name {
        "ECDSA" => Ok(RungAlgo::Ecdsa),
        "SCHNORR" => Ok(RungAlgo::Schnorr),
        "EDDSA" => Ok(RungAlgo::Eddsa),
        other => Err(AeError::Rung(format!("unknown --algo {other:?}"))),
    }
}

pub fn parse_class(class: &str, offset: Option<u32>) -> Result<(BiasType, BiasPosition), AeError> {
    let (t, p) = class
        .split_once('-')
        .ok_or_else(|| AeError::Rung(format!("invalid --class {class:?}")))?;
    let bt = match t {
        "zero" => BiasType::Zero,
        "common" => BiasType::Common,
        _ => return Err(AeError::Rung(format!("invalid --class {class:?}"))),
    };
    let bp = match (p, offset) {
        ("prefix", None) => BiasPosition::Prefix,
        ("suffix", None) => BiasPosition::Suffix,
        ("offset", Some(o)) => BiasPosition::Offset(o),
        ("offset", None) => {
            return Err(AeError::Rung(
                "--offset is required for an offset class".into(),
            ))
        }
        ("prefix" | "suffix", Some(_)) => {
            return Err(AeError::Rung(
                "--offset is only allowed with an offset class".into(),
            ))
        }
        _ => return Err(AeError::Rung(format!("invalid --class {class:?}"))),
    };
    Ok((bt, bp))
}

fn position_code(p: BiasPosition) -> i32 {
    match p {
        BiasPosition::Prefix => 1,
        BiasPosition::Suffix => 2,
        BiasPosition::Offset(o) => POSITION_OFFSET_BASE as i32 + o as i32,
    }
}

fn attack_param(cell: &MeasureCell, reduction: &str, reduction_params: &str) -> pb::AttackParam {
    pb::AttackParam {
        bias_type: match cell.bias_type {
            BiasType::Zero => pb::BiasType::Zero as i32,
            BiasType::Common => pb::BiasType::Common as i32,
        },
        bias_position: position_code(cell.bias_position),
        bias_size: cell.bias_size as i32,
        signature_count: cell.signature_count as i32,
        normalized: cell.normalized,
        reduction: reduction.into(),
        reduction_params: reduction_params.into(),
        eliminate_alpha: cell.eliminate_alpha,
        centering: cell.centering,
        reconcile_orientation: cell.reconcile_orientation,
        window_offsets: vec![0],
        window_ingest_offsets: vec![0],
    }
}

fn be(v: &BigUint, w: usize) -> Result<Vec<u8>, AeError> {
    let b = v.to_bytes_be();
    if b.len() > w {
        return Err(AeError::Rung(format!("scalar wider than {w} bytes")));
    }
    let mut out = vec![0u8; w - b.len()];
    out.extend(b);
    Ok(out)
}

struct Planted {
    pubkey: Vec<u8>,
    sigs: Vec<pb::EmbeddedSig>,
    want: BigUint,
    proto_curve: pb::Curve,
    proto_algo: pb::Algo,
}

fn synth(
    curve: RungCurve,
    algo: RungAlgo,
    bias: &NonceBias,
    count: usize,
    source_normalized: bool,
    rng: &mut ChaCha20Rng,
) -> Result<Planted, AeError> {
    let tune = |e: crate::error::TuneError| AeError::Rung(format!("synth: {e}"));
    match (curve, algo) {
        (RungCurve::Eddsa(ec), RungAlgo::Eddsa) => {
            let b = match bias.position {
                BiasPosition::Offset(o) => match bias.bias_type {
                    BiasType::Zero => synth_eddsa_offset_bundle(ec, o, bias.size, count, rng),
                    BiasType::Common => {
                        synth_eddsa_offset_common_bundle(ec, o, bias.size, count, rng)
                    }
                },
                _ => synth_eddsa_bundle(ec, bias, count, rng),
            }
            .map_err(tune)?;
            let w = ec.encoding_len();
            let mut sigs = Vec::with_capacity(count);
            for (s, r) in b.samples.iter().zip(&b.r_encs) {
                sigs.push(pb::EmbeddedSig {
                    r: r.clone().into(),
                    s: be(&s.s, w)?.into(),
                    msg_hash: be(&s.e, w)?.into(),
                });
            }
            Ok(Planted {
                pubkey: b.pubkey_enc.clone(),
                sigs,
                want: b.secret_scalar.clone(),
                proto_curve: match ec {
                    EddsaCurve::Ed25519 => pb::Curve::Edwards25519,
                    EddsaCurve::Ed448 => pb::Curve::Edwards448,
                },
                proto_algo: pb::Algo::Eddsa,
            })
        }
        (RungCurve::Weierstrass(c), RungAlgo::Schnorr) => {
            let b = match bias.position {
                BiasPosition::Offset(o) => match bias.bias_type {
                    BiasType::Zero => synth_schnorr_offset_bundle(c, o, bias.size, count, rng),
                    BiasType::Common => {
                        synth_schnorr_offset_common_bundle(c, o, bias.size, count, rng)
                    }
                },
                _ => synth_schnorr_bundle(c, bias, count, source_normalized, rng),
            }
            .map_err(tune)?;
            Ok(Planted {
                pubkey: c.encode_field_be(&b.pubkey_x),
                sigs: b
                    .samples
                    .iter()
                    .map(|s| pb::EmbeddedSig {
                        r: c.encode_field_be(&s.r).into(),
                        s: c.encode_field_be(&s.s).into(),
                        msg_hash: c.encode_field_be(&s.h).into(),
                    })
                    .collect(),
                want: b.private_key.clone(),
                proto_curve: proto_weierstrass(c)?,
                proto_algo: pb::Algo::Schnorr,
            })
        }
        (RungCurve::Weierstrass(c), RungAlgo::Ecdsa) => {
            let mut b = match bias.position {
                BiasPosition::Offset(o) => match bias.bias_type {
                    BiasType::Zero => synth_ecdsa_offset_bundle(c, o, bias.size, count, rng),
                    BiasType::Common => {
                        synth_ecdsa_offset_common_bundle(c, o, bias.size, count, rng)
                    }
                },
                _ => synth_ecdsa_bundle(c, bias, count, rng),
            }
            .map_err(tune)?;
            if source_normalized {
                canonicalise_low_s(c, &mut b);
            }
            Ok(Planted {
                pubkey: c.sec1_compress(&b.pubkey),
                sigs: b
                    .samples
                    .iter()
                    .map(|s| pb::EmbeddedSig {
                        r: c.encode_field_be(&s.r).into(),
                        s: c.encode_field_be(&s.s).into(),
                        msg_hash: c.encode_field_be(&s.h).into(),
                    })
                    .collect(),
                want: b.private_key.clone(),
                proto_curve: proto_weierstrass(c)?,
                proto_algo: pb::Algo::Ecdsa,
            })
        }
        (c, a) => Err(AeError::Rung(format!(
            "curve {c:?} does not support algo {a:?}"
        ))),
    }
}

fn proto_weierstrass(c: Curve) -> Result<pb::Curve, AeError> {
    match c {
        Curve::Secp256k1 => Ok(pb::Curve::Secp256k1),
        Curve::Secp256r1 => Ok(pb::Curve::Secp256r1),
        Curve::Secp384r1 => Ok(pb::Curve::Secp384r1),
        Curve::Secp521r1 => Ok(pb::Curve::Secp521r1),
        other => Err(AeError::Rung(format!("unsupported curve {other:?}"))),
    }
}

#[derive(Debug, Serialize)]
struct RungCell<'a> {
    curve: &'a str,
    algo: &'a str,
    class: &'a str,
    source_normalized: bool,
    bias: u32,
    count: u32,
    offset: Option<u32>,
}

#[derive(Debug, Serialize)]
struct RungOut<'a> {
    schema: &'a str,
    cell: RungCell<'a>,
    seed: u64,
    trials: u32,
    recovered: u32,
    wrong: u32,
    mean_attempt_ms: f64,
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct RungTally {
    pub trials: u32,
    pub recovered: u32,
    pub wrong: u32,
    pub mean_attempt_ms: f64,
}

pub fn run_rung(args: &AeRungArgs) -> Result<RungTally, AeError> {
    let source_normalized = args
        .source_normalized
        .ok_or_else(|| AeError::Rung("--source-normalized is required".into()))?;
    if args.trials == 0 {
        return Err(AeError::Rung("--trials must be >= 1".into()));
    }
    let curve = parse_curve(&args.curve)?;
    let algo = parse_algo(&args.algo)?;
    let (bt, bp) = parse_class(&args.class, args.offset)?;
    let raw = std::fs::read(&args.config)
        .map_err(|e| AeError::Io(format!("read {}: {e}", args.config.display())))?;
    let cfg = Config::load_bytes(&raw).map_err(|e| AeError::Rung(format!("config: {e}")))?;
    let rc = match curve {
        RungCurve::Weierstrass(c) => cfg.resolve(c, &args.algo),
        RungCurve::Eddsa(e) => cfg.resolve_eddsa(e, &args.algo),
    };
    let cells: Vec<MeasureCell> = feasible(&rc, source_normalized, 0, args.count)
        .into_iter()
        .filter(|c| {
            c.bias_type == bt
                && c.bias_position == bp
                && c.bias_size == args.bias
                && c.signature_count == args.count
        })
        .collect();
    let [cell] = cells.as_slice() else {
        return Err(AeError::Rung(format!(
            "({}, bias {}, count {}) is {} cells of the scheduler's ladder, want exactly 1",
            args.class,
            args.bias,
            args.count,
            cells.len()
        )));
    };
    let param = attack_param(cell, &rc.reduction, &rc.reduction_params.to_string());
    let bias = cell.nonce_bias();
    let mut recovered = 0;
    let mut wrong = 0;
    let mut total_ms = 0.0;
    for t in 0..args.trials {
        let mut rng =
            ChaCha20Rng::seed_from_u64(args.seed ^ (u64::from(t) + 1).wrapping_mul(TRIAL_MIX));
        let p = synth(
            curve,
            algo,
            &bias,
            args.count as usize,
            source_normalized,
            &mut rng,
        )?;
        let mut job_id = vec![0u8; 16];
        job_id[..4].copy_from_slice(&t.to_be_bytes());
        let job = pb::AttackJob {
            job_id: job_id.into(),
            pubkey: p.pubkey.into(),
            curve: p.proto_curve as i32,
            algo: p.proto_algo as i32,
            params: vec![param.clone()],
            source: "ae-rung".into(),
            signatures: p.sigs,
        };
        let prep =
            worker::run::prepare_job(job).map_err(|e| AeError::Job(format!("trial {t}: {e}")))?;
        let start = Instant::now();
        let res = worker::dispatch::run_job(&prep.job, &prep.input, &prep.resolved);
        total_ms += start.elapsed().as_secs_f64() * 1000.0;
        if res.attempts.len() != 1 {
            return Err(AeError::Job(format!(
                "trial {t}: {} attempts for one param",
                res.attempts.len()
            )));
        }
        let at = &res.attempts[0];
        match pb::Outcome::try_from(at.outcome) {
            Ok(pb::Outcome::Success) => match &at.payload {
                Some(pb::attempt_result::Payload::RecoveredPrivateKey(k)) => {
                    if BigUint::from_bytes_be(k) == p.want {
                        recovered += 1;
                    } else {
                        wrong += 1;
                    }
                }
                other => {
                    return Err(AeError::Job(format!(
                        "trial {t}: SUCCESS without a key: {other:?}"
                    )))
                }
            },
            Ok(pb::Outcome::Failure) => {}
            other => {
                return Err(AeError::Job(format!(
                    "trial {t}: attempt outcome {other:?}: {:?}",
                    at.payload
                )))
            }
        }
    }
    let tally = RungTally {
        trials: args.trials,
        recovered,
        wrong,
        mean_attempt_ms: total_ms / f64::from(args.trials),
    };
    let out = RungOut {
        schema: RUNG_SCHEMA,
        cell: RungCell {
            curve: &args.curve,
            algo: &args.algo,
            class: &args.class,
            source_normalized,
            bias: args.bias,
            count: args.count,
            offset: args.offset,
        },
        seed: args.seed,
        trials: tally.trials,
        recovered,
        wrong,
        mean_attempt_ms: tally.mean_attempt_ms,
    };
    let mut text = to_json(&out)?;
    text.push('\n');
    write_text(&args.out, &text)?;
    Ok(tally)
}
