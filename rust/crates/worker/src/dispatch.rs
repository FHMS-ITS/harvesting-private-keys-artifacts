use std::time::{Instant, SystemTime, UNIX_EPOCH};

use biased_nonces_schemas::biased_nonces::v1 as pb;
use curve_ops::eddsa::{self, EddsaCurve};
use curve_ops::{AffinePoint, Curve};
use hnp::ehnp::{
    build_ecdsa_ehnp_common_offset, build_ecdsa_ehnp_zero_offset, build_eddsa_ehnp_common_offset,
    build_eddsa_ehnp_zero_offset, build_schnorr_ehnp_common_offset, build_schnorr_ehnp_zero_offset,
    solve_ecdsa_ehnp, solve_eddsa_ehnp, solve_schnorr_ehnp,
};
use hnp::{
    build_ecdsa_hnp, build_eddsa_hnp, build_schnorr_hnp, build_schnorr_hnp_oriented, solve_ecdsa,
    solve_eddsa, solve_schnorr, BiasPosition, BiasType, EcdsaSample, EddsaSample, HnpOptions,
    NonceBias, Outcome, Reducer, SchnorrSample,
};
use lattice_ffi::reducer_from_params;
use num_bigint::BigUint;

use crate::params::ParamsRow;

const ORIENTATION_BRUTEFORCE_N: usize = 3;

const MAX_SIGNATURE_COUNT: u32 = 1024;

#[derive(Clone, Debug)]
pub struct FetchedSig {
    pub r: BigUint,
    pub s: BigUint,
    pub msg_hash: BigUint,
}

#[derive(Clone, Debug)]
pub struct EddsaFetchedSig {
    pub r_enc: Vec<u8>,
    pub e: BigUint,
    pub s: BigUint,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ResolvedCurve {
    Weierstrass(Curve),
    Eddsa(EddsaCurve),
}

pub enum JobInput {
    Weierstrass {
        curve: Curve,
        sigs: Vec<FetchedSig>,
    },
    Eddsa {
        curve: EddsaCurve,
        sigs: Vec<EddsaFetchedSig>,
    },
}

pub enum Resolved {
    Params(ParamsRow),
    Failed(String),
}

pub fn curve_from_proto(c: pb::Curve) -> Option<Curve> {
    use pb::Curve as P;
    Some(match c {
        P::Secp256k1 => Curve::Secp256k1,
        P::Secp256r1 => Curve::Secp256r1,
        P::Secp384r1 => Curve::Secp384r1,
        P::Secp521r1 => Curve::Secp521r1,
        P::Brainpoolp256r1 => Curve::BrainpoolP256r1,
        P::Brainpoolp384r1 => Curve::BrainpoolP384r1,
        P::Brainpoolp512r1 => Curve::BrainpoolP512r1,
        P::Edwards25519 | P::Edwards448 => return None,
        P::Unspecified => return None,
    })
}

pub fn eddsa_curve_from_proto(c: pb::Curve) -> Option<EddsaCurve> {
    use pb::Curve as P;
    match c {
        P::Edwards25519 => Some(EddsaCurve::Ed25519),
        P::Edwards448 => Some(EddsaCurve::Ed448),
        _ => None,
    }
}

pub fn run_job(
    job: &pb::AttackJob,
    input: &JobInput,
    resolved: &[(pb::AttackParam, Resolved)],
) -> pb::AttackJobResult {
    match input {
        JobInput::Weierstrass { curve, sigs } => run_job_weierstrass(job, *curve, sigs, resolved),
        JobInput::Eddsa { curve, sigs } => run_job_eddsa(job, *curve, sigs, resolved),
    }
}

fn run_job_weierstrass(
    job: &pb::AttackJob,
    curve: Curve,
    sigs: &[FetchedSig],
    resolved: &[(pb::AttackParam, Resolved)],
) -> pb::AttackJobResult {
    let algo = job.algo();
    let (point, x) = match decode_pubkey(curve, algo, &job.pubkey) {
        Ok(pair) => pair,
        Err(msg) => {
            let attempts = resolved
                .iter()
                .map(|(param, _)| error_attempt(param, msg.clone()))
                .collect();
            return job_result(
                job,
                attempts,
                Vec::new(),
                Vec::new(),
                String::new(),
                String::new(),
            );
        }
    };

    let mut attempts = Vec::with_capacity(resolved.len());
    let mut recovery_signatures = Vec::new();
    let mut recovery_orientations = Vec::new();
    let mut winning_reduction = String::new();
    let mut winning_reduction_params = String::new();
    for (param, res) in resolved {
        let (attempt, orientation, winning) = match res {
            Resolved::Failed(msg) => (error_attempt(param, msg.clone()), Vec::new(), None),
            Resolved::Params(row) => {
                let windows = param_windows(param);
                let (attempt, orientation, _tried, winning) = run_param_over_windows(
                    param, job, curve, algo, &point, &x, sigs, row, &windows,
                );
                (attempt, orientation, winning)
            }
        };
        let success = attempt.outcome == pb::Outcome::Success as i32;
        if success {
            if let (Resolved::Params(row), Some((array_offset, _ingest_offset))) = (res, winning) {
                recovery_signatures = reduced_signature_set(
                    curve,
                    &sigs[array_offset..],
                    row.signature_count as usize,
                );
                recovery_orientations = orientation;
                winning_reduction = row.reduction.clone();
                winning_reduction_params = row.reduction_params.to_string();
            }
        }
        attempts.push(attempt);
        if success {
            break;
        }
    }

    job_result(
        job,
        attempts,
        recovery_signatures,
        recovery_orientations,
        winning_reduction,
        winning_reduction_params,
    )
}

fn run_job_eddsa(
    job: &pb::AttackJob,
    curve: EddsaCurve,
    sigs: &[EddsaFetchedSig],
    resolved: &[(pb::AttackParam, Resolved)],
) -> pb::AttackJobResult {
    let a_enc = match decode_pubkey_eddsa(curve, &job.pubkey) {
        Ok(a) => a,
        Err(msg) => {
            let attempts = resolved
                .iter()
                .map(|(param, _)| error_attempt(param, msg.clone()))
                .collect();
            return job_result(
                job,
                attempts,
                Vec::new(),
                Vec::new(),
                String::new(),
                String::new(),
            );
        }
    };

    let mut attempts = Vec::with_capacity(resolved.len());
    let mut recovery_signatures = Vec::new();
    let mut winning_reduction = String::new();
    let mut winning_reduction_params = String::new();
    for (param, res) in resolved {
        let (attempt, winning) = match res {
            Resolved::Failed(msg) => (error_attempt(param, msg.clone()), None),
            Resolved::Params(row) => {
                let windows = param_windows(param);
                let (attempt, _tried, winning) =
                    run_param_over_windows_eddsa(param, curve, &a_enc, sigs, row, &windows);
                (attempt, winning)
            }
        };
        let success = attempt.outcome == pb::Outcome::Success as i32;
        if success {
            if let (Resolved::Params(row), Some((array_offset, _ingest_offset))) = (res, winning) {
                recovery_signatures = reduced_signature_set_eddsa(
                    curve,
                    &sigs[array_offset..],
                    row.signature_count as usize,
                );
                winning_reduction = row.reduction.clone();
                winning_reduction_params = row.reduction_params.to_string();
            }
        }
        attempts.push(attempt);
        if success {
            break;
        }
    }

    job_result(
        job,
        attempts,
        recovery_signatures,
        Vec::new(),
        winning_reduction,
        winning_reduction_params,
    )
}

#[allow(clippy::too_many_arguments)]
fn run_param_over_windows(
    param: &pb::AttackParam,
    job: &pb::AttackJob,
    curve: Curve,
    algo: pb::Algo,
    point: &AffinePoint,
    x: &BigUint,
    sigs: &[FetchedSig],
    row: &ParamsRow,
    windows: &[(usize, u32)],
) -> (pb::AttemptResult, Vec<bool>, usize, Option<(usize, u32)>) {
    let mut tried = 0usize;
    let mut last: Option<(pb::AttemptResult, Vec<bool>)> = None;
    for &(array_offset, ingest_offset) in windows {
        tried += 1;
        let (mut attempt, orientation) =
            run_attempt(param, job, curve, algo, point, x, sigs, array_offset, row);
        if attempt.outcome == pb::Outcome::Success as i32 {
            attempt.windows_tried = tried as i32;
            attempt.winning_offset = ingest_offset;
            return (
                attempt,
                orientation,
                tried,
                Some((array_offset, ingest_offset)),
            );
        }
        last = Some((attempt, orientation));
    }
    let (mut attempt, orientation) = last.expect("window list is non-empty");
    attempt.windows_tried = tried as i32;
    (attempt, orientation, tried, None)
}

fn run_param_over_windows_eddsa(
    param: &pb::AttackParam,
    curve: EddsaCurve,
    a_enc: &[u8],
    sigs: &[EddsaFetchedSig],
    row: &ParamsRow,
    windows: &[(usize, u32)],
) -> (pb::AttemptResult, usize, Option<(usize, u32)>) {
    let mut tried = 0usize;
    let mut last: Option<pb::AttemptResult> = None;
    for &(array_offset, ingest_offset) in windows {
        tried += 1;
        let mut attempt = run_attempt_eddsa(param, curve, a_enc, sigs, array_offset, row);
        if attempt.outcome == pb::Outcome::Success as i32 {
            attempt.windows_tried = tried as i32;
            attempt.winning_offset = ingest_offset;
            return (attempt, tried, Some((array_offset, ingest_offset)));
        }
        last = Some(attempt);
    }
    let mut attempt = last.expect("window list is non-empty");
    attempt.windows_tried = tried as i32;
    (attempt, tried, None)
}

fn reduced_signature_set(curve: Curve, sigs: &[FetchedSig], count: usize) -> Vec<pb::SignatureRef> {
    sigs[..count]
        .iter()
        .map(|s| pb::SignatureRef {
            r: curve.encode_field_be(&s.r).into(),
            msg_hash: curve.encode_field_be(&s.msg_hash).into(),
        })
        .collect()
}

fn reduced_signature_set_eddsa(
    curve: EddsaCurve,
    sigs: &[EddsaFetchedSig],
    count: usize,
) -> Vec<pb::SignatureRef> {
    sigs[..count]
        .iter()
        .map(|s| pb::SignatureRef {
            r: s.r_enc.clone().into(),
            msg_hash: be_fixed(&s.e, curve.encoding_len()).into(),
        })
        .collect()
}

pub fn decode_pubkey_eddsa(curve: EddsaCurve, pubkey: &[u8]) -> Result<Vec<u8>, String> {
    let want = curve.encoding_len();
    if pubkey.len() != want {
        return Err(format!(
            "eddsa pubkey: expected {want}-byte encoded point, got {}",
            pubkey.len()
        ));
    }
    if !eddsa::point_is_valid(curve, pubkey) {
        return Err("eddsa pubkey does not decode to a curve point".to_string());
    }
    Ok(pubkey.to_vec())
}

fn run_attempt_eddsa(
    param: &pb::AttackParam,
    curve: EddsaCurve,
    a_enc: &[u8],
    sigs: &[EddsaFetchedSig],
    offset: usize,
    row: &ParamsRow,
) -> pb::AttemptResult {
    let start = Instant::now();
    if row.signature_count > MAX_SIGNATURE_COUNT {
        return error_attempt_timed(
            param,
            format!(
                "signature_count {} exceeds the safety cap {MAX_SIGNATURE_COUNT} (the lattice dimension would OOM the worker); refusing to build the lattice",
                row.signature_count
            ),
            start,
        );
    }
    let count = row.signature_count as usize;
    if offset + count > sigs.len() {
        return error_attempt_timed(
            param,
            format!(
                "window [{offset}..{}) exceeds the {} fetched signatures",
                offset + count,
                sigs.len()
            ),
            start,
        );
    }
    let reducer = match reducer_from_params(&row.reduction, &row.reduction_params) {
        Ok(r) => r,
        Err(e) => return error_attempt_timed(param, format!("reduction params: {e}"), start),
    };
    let opts = HnpOptions {
        centering: param.centering,
        eliminate_alpha: row.eliminate_alpha,
    };
    let samples: Vec<EddsaSample> = sigs[offset..offset + count]
        .iter()
        .map(|s| EddsaSample {
            e: s.e.clone(),
            s: s.s.clone(),
        })
        .collect();
    let outcome = solve_eddsa_attempt(curve, &samples, a_enc, &row.bias, opts, reducer.as_ref());
    let wall_time_us = start.elapsed().as_micros() as i64;
    match outcome {
        Ok(Outcome::Success(key)) => attempt_with(
            param,
            pb::Outcome::Success,
            wall_time_us,
            Some(pb::attempt_result::Payload::RecoveredPrivateKey(
                be_fixed(&key, curve.encoding_len()).into(),
            )),
        ),
        Ok(Outcome::Failure) => attempt_with(param, pb::Outcome::Failure, wall_time_us, None),
        Err(msg) => error_attempt_timed(param, msg, start),
    }
}

pub fn solve_eddsa_attempt(
    curve: EddsaCurve,
    samples: &[EddsaSample],
    a_enc: &[u8],
    bias: &NonceBias,
    opts: HnpOptions,
    reducer: &dyn Reducer,
) -> Result<Outcome, String> {
    if let BiasPosition::Offset(offset) = bias.position {
        return solve_eddsa_ehnp_attempt(
            curve,
            samples,
            a_enc,
            bias.bias_type,
            offset,
            bias.size,
            opts.eliminate_alpha,
            reducer,
        );
    }
    let inst =
        build_eddsa_hnp(curve, samples, bias, opts).map_err(|e| format!("build hnp: {e:?}"))?;
    solve_eddsa(&inst, reducer, curve, a_enc).map_err(|e| format!("solve: {}", e.0))
}

#[allow(clippy::too_many_arguments)]
fn solve_eddsa_ehnp_attempt(
    curve: EddsaCurve,
    samples: &[EddsaSample],
    a_enc: &[u8],
    bias_type: BiasType,
    offset: u32,
    bias_size: u32,
    eliminate_alpha: bool,
    reducer: &dyn Reducer,
) -> Result<Outcome, String> {
    if eliminate_alpha {
        return Err(OFFSET_ELIMINATE_ALPHA_UNSUPPORTED.to_string());
    }
    let inst = match bias_type {
        BiasType::Zero => build_eddsa_ehnp_zero_offset(curve, samples, offset, bias_size)
            .map_err(|e| format!("build eddsa ehnp zero-offset: {e:?}"))?,
        BiasType::Common => build_eddsa_ehnp_common_offset(curve, samples, offset, bias_size)
            .map_err(|e| format!("build eddsa ehnp common-offset: {e:?}"))?,
    };
    solve_eddsa_ehnp(&inst, reducer, curve, a_enc).map_err(|e| format!("solve eddsa ehnp: {}", e.0))
}

fn be_fixed(v: &BigUint, width: usize) -> Vec<u8> {
    let raw = v.to_bytes_be();
    let mut out = vec![0u8; width.saturating_sub(raw.len())];
    out.extend_from_slice(&raw);
    out
}

pub fn decode_pubkey(
    curve: Curve,
    algo: pb::Algo,
    pubkey: &[u8],
) -> Result<(AffinePoint, BigUint), String> {
    let xonly_tagged;
    let bytes: &[u8] = match algo {
        pb::Algo::Schnorr => {
            let fw = curve.field_bytes();
            if pubkey.len() != fw {
                return Err(format!(
                    "schnorr pubkey: expected {fw}-byte x-only, got {}",
                    pubkey.len()
                ));
            }
            let mut v = Vec::with_capacity(1 + fw);
            v.push(0x02);
            v.extend_from_slice(pubkey);
            xonly_tagged = v;
            &xonly_tagged
        }
        _ => pubkey,
    };
    match curve.sec1_decompress(bytes) {
        Ok(AffinePoint::Affine { x, y }) => Ok((AffinePoint::Affine { x: x.clone(), y }, x)),
        Ok(AffinePoint::Infinity) => Err("pubkey is the point at infinity".to_string()),
        Err(e) => Err(format!("pubkey decompress: {e:?}")),
    }
}

pub(crate) fn error_job_result(job: &pb::AttackJob, message: &str) -> pb::AttackJobResult {
    let attempts = job
        .params
        .iter()
        .map(|param| error_attempt(param, message.to_string()))
        .collect();
    job_result(
        job,
        attempts,
        Vec::new(),
        Vec::new(),
        String::new(),
        String::new(),
    )
}

#[allow(clippy::too_many_arguments)]
fn job_result(
    job: &pb::AttackJob,
    attempts: Vec<pb::AttemptResult>,
    recovery_signatures: Vec<pb::SignatureRef>,
    recovery_orientations: Vec<bool>,
    winning_reduction: String,
    winning_reduction_params: String,
) -> pb::AttackJobResult {
    pb::AttackJobResult {
        job_id: job.job_id.clone(),
        pubkey: job.pubkey.clone(),
        curve: job.curve,
        algo: job.algo,
        source: job.source.clone(),
        attempts,
        recovery_signatures,
        recovery_orientations,
        winning_reduction,
        winning_reduction_params,
    }
}

fn param_windows(param: &pb::AttackParam) -> Vec<(usize, u32)> {
    param
        .window_offsets
        .iter()
        .zip(&param.window_ingest_offsets)
        .map(|(&o, &io)| (o as usize, io))
        .collect()
}

#[allow(clippy::too_many_arguments)]
fn run_attempt(
    param: &pb::AttackParam,
    job: &pb::AttackJob,
    curve: Curve,
    algo: pb::Algo,
    point: &AffinePoint,
    x: &BigUint,
    sigs: &[FetchedSig],
    offset: usize,
    row: &ParamsRow,
) -> (pb::AttemptResult, Vec<bool>) {
    let _ = job;
    let start = Instant::now();
    if row.signature_count > MAX_SIGNATURE_COUNT {
        return (
            error_attempt_timed(
                param,
                format!(
                    "signature_count {} exceeds the safety cap {MAX_SIGNATURE_COUNT} (the lattice dimension would OOM the worker); refusing to build the lattice",
                    row.signature_count
                ),
                start,
            ),
            Vec::new(),
        );
    }
    let count = row.signature_count as usize;
    if offset + count > sigs.len() {
        return (
            error_attempt_timed(
                param,
                format!(
                    "window [{offset}..{}) exceeds the {} fetched signatures",
                    offset + count,
                    sigs.len()
                ),
                start,
            ),
            Vec::new(),
        );
    }
    let reducer = match reducer_from_params(&row.reduction, &row.reduction_params) {
        Ok(r) => r,
        Err(e) => {
            return (
                error_attempt_timed(param, format!("reduction params: {e}"), start),
                Vec::new(),
            )
        }
    };

    let reconcile_orientation = param.reconcile_orientation;
    let hnp_algo = match algo {
        pb::Algo::Ecdsa => hnp::Algo::Ecdsa,
        pb::Algo::Schnorr => hnp::Algo::Schnorr,
        pb::Algo::Eddsa | pb::Algo::Unspecified => {
            return (
                error_attempt_timed(
                    param,
                    format!("algo {algo:?} is not valid on the Weierstrass dispatch path"),
                    start,
                ),
                Vec::new(),
            )
        }
    };
    let opts = HnpOptions {
        centering: param.centering,
        eliminate_alpha: row.eliminate_alpha,
    };

    let mut orientation: Vec<bool> = Vec::new();

    let outcome: Result<Outcome, String> = match hnp_algo {
        hnp::Algo::Ecdsa => {
            let samples: Vec<EcdsaSample> = sigs[offset..offset + count]
                .iter()
                .map(|s| EcdsaSample {
                    h: s.msg_hash.clone(),
                    r: s.r.clone(),
                    s: s.s.clone(),
                })
                .collect();
            solve_ecdsa_attempt(
                curve,
                reconcile_orientation,
                &samples,
                &row.bias,
                opts,
                reducer.as_ref(),
                point,
                &mut orientation,
            )
        }
        hnp::Algo::Schnorr => {
            let samples: Vec<SchnorrSample> = sigs[offset..offset + count]
                .iter()
                .map(|s| SchnorrSample {
                    h: s.msg_hash.clone(),
                    r: s.r.clone(),
                    s: s.s.clone(),
                })
                .collect();
            solve_schnorr_attempt(
                curve,
                &samples,
                x,
                &row.bias,
                opts,
                reducer.as_ref(),
                reconcile_orientation,
                &mut orientation,
            )
        }
    };

    let wall_time_us = start.elapsed().as_micros() as i64;
    let attempt = match outcome {
        Ok(Outcome::Success(key)) => attempt_with(
            param,
            pb::Outcome::Success,
            wall_time_us,
            Some(pb::attempt_result::Payload::RecoveredPrivateKey(
                curve.encode_field_be(&key).into(),
            )),
        ),
        Ok(Outcome::Failure) => attempt_with(param, pb::Outcome::Failure, wall_time_us, None),
        Err(msg) => return (error_attempt_timed(param, msg, start), Vec::new()),
    };
    if attempt.outcome == pb::Outcome::Success as i32
        && reconcile_orientation
        && orientation.is_empty()
    {
        orientation = vec![false; count];
    }
    (attempt, orientation)
}

fn attempt_with(
    param: &pb::AttackParam,
    outcome: pb::Outcome,
    wall_time_us: i64,
    payload: Option<pb::attempt_result::Payload>,
) -> pb::AttemptResult {
    pb::AttemptResult {
        bias_type: param.bias_type,
        bias_position: param.bias_position,
        bias_size: param.bias_size,
        signature_count: param.signature_count,
        normalized: param.normalized,
        outcome: outcome as i32,
        wall_time_us,
        completed_at_ms: now_ms(),
        payload,
        reconcile_orientation: param.reconcile_orientation,
        windows_tried: 0,
        winning_offset: 0,
    }
}

#[allow(clippy::too_many_arguments)]
pub fn solve_ecdsa_attempt(
    curve: Curve,
    reconcile_orientation: bool,
    samples: &[EcdsaSample],
    bias: &NonceBias,
    opts: HnpOptions,
    reducer: &dyn Reducer,
    point: &AffinePoint,
    orientation: &mut Vec<bool>,
) -> Result<Outcome, String> {
    if let BiasPosition::Offset(offset) = bias.position {
        return solve_ecdsa_ehnp_attempt(
            curve,
            samples,
            bias.bias_type,
            offset,
            bias.size,
            opts.eliminate_alpha,
            reducer,
            point,
        );
    }

    if reconcile_orientation && bias.bias_type == BiasType::Common {
        let n = curve.order();
        let amb: Vec<usize> = (0..samples.len())
            .filter(|&i| &samples[i].s * 2u32 < n)
            .collect();
        if (1..=ORIENTATION_BRUTEFORCE_N).contains(&amb.len()) {
            return solve_ecdsa_low_s_common(
                curve,
                samples,
                &amb,
                &n,
                reducer,
                bias,
                opts,
                point,
                orientation,
            );
        }
    }
    let inst =
        build_ecdsa_hnp(curve, samples, bias, opts).map_err(|e| format!("build hnp: {e:?}"))?;
    solve_ecdsa(&inst, reducer, curve, point).map_err(|e| format!("solve: {}", e.0))
}

const OFFSET_ELIMINATE_ALPHA_UNSUPPORTED: &str =
    "offset (EHNP) rows retain α by construction; eliminate_alpha=true is unsupported (the α-eliminated EHNP form was removed)";

#[allow(clippy::too_many_arguments)]
fn solve_ecdsa_ehnp_attempt(
    curve: Curve,
    samples: &[EcdsaSample],
    bias_type: BiasType,
    offset: u32,
    bias_size: u32,
    eliminate_alpha: bool,
    reducer: &dyn Reducer,
    point: &AffinePoint,
) -> Result<Outcome, String> {
    if eliminate_alpha {
        return Err(OFFSET_ELIMINATE_ALPHA_UNSUPPORTED.to_string());
    }
    let inst = match bias_type {
        BiasType::Zero => build_ecdsa_ehnp_zero_offset(curve, samples, offset, bias_size)
            .map_err(|e| format!("build ehnp zero-offset: {e:?}"))?,
        BiasType::Common => build_ecdsa_ehnp_common_offset(curve, samples, offset, bias_size)
            .map_err(|e| format!("build ehnp common-offset: {e:?}"))?,
    };
    solve_ecdsa_ehnp(&inst, reducer, curve, point).map_err(|e| format!("solve ehnp: {}", e.0))
}

#[allow(clippy::too_many_arguments)]
pub fn solve_schnorr_attempt(
    curve: Curve,
    samples: &[SchnorrSample],
    pubkey_x: &BigUint,
    bias: &NonceBias,
    opts: HnpOptions,
    reducer: &dyn Reducer,
    reconcile_orientation: bool,
    orientation: &mut Vec<bool>,
) -> Result<Outcome, String> {
    if let BiasPosition::Offset(offset) = bias.position {
        return solve_schnorr_ehnp_attempt(
            curve,
            samples,
            pubkey_x,
            bias.bias_type,
            offset,
            bias.size,
            opts.eliminate_alpha,
            reducer,
        );
    }
    if reconcile_orientation
        && bias.bias_type == BiasType::Common
        && samples.len() <= ORIENTATION_BRUTEFORCE_N
    {
        let amb: Vec<usize> = (0..samples.len()).collect();
        return solve_schnorr_with_orientation(
            curve,
            samples,
            pubkey_x,
            &amb,
            reducer,
            bias,
            opts,
            orientation,
        );
    }
    let inst = build_schnorr_hnp(curve, samples, pubkey_x, bias, opts)
        .map_err(|e| format!("build hnp: {e:?}"))?;
    solve_schnorr(&inst, reducer, curve, pubkey_x).map_err(|e| format!("solve: {}", e.0))
}

#[allow(clippy::too_many_arguments)]
fn solve_schnorr_with_orientation(
    curve: Curve,
    samples: &[SchnorrSample],
    pubkey_x: &BigUint,
    amb: &[usize],
    reducer: &dyn Reducer,
    bias: &NonceBias,
    opts: HnpOptions,
    orientation: &mut Vec<bool>,
) -> Result<Outcome, String> {
    for combo in 0u32..(1u32 << amb.len()) {
        let mut flip = vec![false; samples.len()];
        for (bit, &idx) in amb.iter().enumerate() {
            if combo & (1 << bit) != 0 {
                flip[idx] = true;
            }
        }
        let inst = build_schnorr_hnp_oriented(curve, samples, pubkey_x, bias, opts, &flip)
            .map_err(|e| format!("build hnp: {e:?}"))?;
        match solve_schnorr(&inst, reducer, curve, pubkey_x)
            .map_err(|e| format!("solve: {}", e.0))?
        {
            Outcome::Success(k) => {
                *orientation = flip;
                return Ok(Outcome::Success(k));
            }
            Outcome::Failure => {}
        }
    }
    Ok(Outcome::Failure)
}

#[allow(clippy::too_many_arguments)]
fn solve_schnorr_ehnp_attempt(
    curve: Curve,
    samples: &[SchnorrSample],
    pubkey_x: &BigUint,
    bias_type: BiasType,
    offset: u32,
    bias_size: u32,
    eliminate_alpha: bool,
    reducer: &dyn Reducer,
) -> Result<Outcome, String> {
    if eliminate_alpha {
        return Err(OFFSET_ELIMINATE_ALPHA_UNSUPPORTED.to_string());
    }
    let inst = match bias_type {
        BiasType::Zero => {
            build_schnorr_ehnp_zero_offset(curve, samples, pubkey_x, offset, bias_size)
                .map_err(|e| format!("build schnorr ehnp zero-offset: {e:?}"))?
        }
        BiasType::Common => {
            build_schnorr_ehnp_common_offset(curve, samples, pubkey_x, offset, bias_size)
                .map_err(|e| format!("build schnorr ehnp common-offset: {e:?}"))?
        }
    };
    solve_schnorr_ehnp(&inst, reducer, curve, pubkey_x)
        .map_err(|e| format!("solve schnorr ehnp: {}", e.0))
}

#[allow(clippy::too_many_arguments)]
fn solve_ecdsa_low_s_common(
    curve: Curve,
    samples: &[EcdsaSample],
    amb: &[usize],
    n: &BigUint,
    reducer: &dyn Reducer,
    bias: &NonceBias,
    opts: HnpOptions,
    point: &AffinePoint,
    orientation: &mut Vec<bool>,
) -> Result<Outcome, String> {
    for combo in 0u32..(1u32 << amb.len()) {
        let mut flip = vec![false; samples.len()];
        for (bit, &idx) in amb.iter().enumerate() {
            if combo & (1 << bit) != 0 {
                flip[idx] = true;
            }
        }
        let mut flipped = samples.to_vec();
        for (idx, &f) in flip.iter().enumerate() {
            if f {
                flipped[idx].s = n - &flipped[idx].s;
            }
        }
        let inst = build_ecdsa_hnp(curve, &flipped, bias, opts)
            .map_err(|e| format!("build hnp: {e:?}"))?;
        match solve_ecdsa(&inst, reducer, curve, point).map_err(|e| format!("solve: {}", e.0))? {
            Outcome::Success(k) => {
                *orientation = flip;
                return Ok(Outcome::Success(k));
            }
            Outcome::Failure => {}
        }
    }
    Ok(Outcome::Failure)
}

fn error_attempt(param: &pb::AttackParam, message: String) -> pb::AttemptResult {
    attempt_with(
        param,
        pb::Outcome::Error,
        0,
        Some(pb::attempt_result::Payload::ErrorMessage(message)),
    )
}

fn error_attempt_timed(
    param: &pb::AttackParam,
    message: String,
    start: Instant,
) -> pb::AttemptResult {
    attempt_with(
        param,
        pb::Outcome::Error,
        start.elapsed().as_micros() as i64,
        Some(pb::attempt_result::Payload::ErrorMessage(message)),
    )
}

fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("system clock is set before UNIX_EPOCH (1970-01-01 UTC)")
        .as_millis() as i64
}

#[cfg(test)]
mod tests {
    use super::*;
    use hnp::{
        build_schnorr_hnp_oriented, BiasPosition, BiasType, HnpError, HnpOptions, NonceBias,
    };
    use rand::SeedableRng;
    use rand_chacha::ChaCha20Rng;
    use serde_json::json;

    use tools::synth::{
        canonicalise_low_s, synth_ecdsa_bundle, synth_ecdsa_offset_bundle,
        synth_ecdsa_offset_common_bundle, synth_ecdsa_unbiased_bundle, synth_schnorr_bundle,
        synth_schnorr_offset_bundle, synth_schnorr_offset_common_bundle,
    };

    fn run_job_w(
        job: &pb::AttackJob,
        curve: Curve,
        sigs: &[FetchedSig],
        resolved: &[(pb::AttackParam, Resolved)],
    ) -> pb::AttackJobResult {
        run_job(
            job,
            &JobInput::Weierstrass {
                curve,
                sigs: sigs.to_vec(),
            },
            resolved,
        )
    }

    #[test]
    fn decode_pubkey_eddsa_validates_length_and_point() {
        for curve in [EddsaCurve::Ed25519, EddsaCurve::Ed448] {
            let a_enc = eddsa::scalar_mul_base_encoded(curve, &BigUint::from(42u32));
            assert_eq!(decode_pubkey_eddsa(curve, &a_enc).unwrap(), a_enc);
            let err = decode_pubkey_eddsa(curve, &a_enc[..a_enc.len() - 1]).unwrap_err();
            assert!(err.contains("encoded point"), "msg: {err}");
        }
    }

    fn bias_codes(bias: &NonceBias) -> (i32, i32) {
        let bias_type = match bias.bias_type {
            BiasType::Zero => pb::BiasType::Zero as i32,
            BiasType::Common => pb::BiasType::Common as i32,
        };
        let bias_position = match bias.position {
            BiasPosition::Prefix => 1,
            BiasPosition::Suffix => 2,
            BiasPosition::Offset(off) => hnp::POSITION_OFFSET_BASE as i32 + off as i32,
        };
        (bias_type, bias_position)
    }

    fn attack_param(
        bias: &NonceBias,
        signature_count: u32,
        eliminate_alpha: bool,
        centering: bool,
        reconcile_orientation: bool,
    ) -> pb::AttackParam {
        let (bias_type, bias_position) = bias_codes(bias);
        pb::AttackParam {
            bias_type,
            bias_position,
            bias_size: bias.size as i32,
            signature_count: signature_count as i32,
            normalized: false,
            reduction: "flatter".into(),
            reduction_params: "{}".into(),
            eliminate_alpha,
            centering,
            reconcile_orientation,
            window_offsets: vec![0],
            window_ingest_offsets: vec![0],
        }
    }

    fn resolved_one(param: &pb::AttackParam, bias: NonceBias) -> Vec<(pb::AttackParam, Resolved)> {
        let row = ParamsRow {
            bias,
            signature_count: param.signature_count as u32,
            eliminate_alpha: param.eliminate_alpha,
            reduction: param.reduction.clone(),
            reduction_params: json!({}),
        };
        vec![(param.clone(), Resolved::Params(row))]
    }

    fn ecdsa_job_with(pubkey: Vec<u8>, param: &pb::AttackParam) -> pb::AttackJob {
        pb::AttackJob {
            job_id: "j".into(),
            pubkey: pubkey.into(),
            curve: pb::Curve::Secp256k1 as i32,
            algo: pb::Algo::Ecdsa as i32,
            params: vec![param.clone()],
            signatures: Vec::new(),
            source: "test".into(),
        }
    }

    fn sigs_from(bundle: &tools::synth::EcdsaBundle) -> Vec<FetchedSig> {
        bundle
            .samples
            .iter()
            .map(|s| FetchedSig {
                r: s.r.clone(),
                s: s.s.clone(),
                msg_hash: s.h.clone(),
            })
            .collect()
    }

    #[test]
    fn recovers_planted_ecdsa_key() {
        let curve = Curve::Secp256k1;
        let bias = NonceBias {
            size: 200,
            position: BiasPosition::Prefix,
            bias_type: BiasType::Zero,
        };
        let mut rng = ChaCha20Rng::seed_from_u64(7);
        let bundle = synth_ecdsa_bundle(curve, &bias, 4, &mut rng).unwrap();
        let sigs = sigs_from(&bundle);
        let pubkey = curve.sec1_compress(&bundle.pubkey);

        let param = attack_param(&bias, 4, true, true, false);
        let mut job = ecdsa_job_with(pubkey, &param);
        job.job_id = "job-1".into();
        let resolved = resolved_one(&param, bias);

        let result = run_job_w(&job, curve, &sigs, &resolved);
        assert_eq!(result.attempts.len(), 1);
        let a = &result.attempts[0];
        assert_eq!(a.outcome, pb::Outcome::Success as i32, "expected SUCCESS");
        assert_eq!(a.bias_type, pb::BiasType::Zero as i32);
        assert_eq!(a.bias_position, 1, "prefix");
        assert_eq!(a.bias_size, 200);
        assert_eq!(a.signature_count, 4);
        match &a.payload {
            Some(pb::attempt_result::Payload::RecoveredPrivateKey(k)) => {
                assert_eq!(
                    k.as_ref(),
                    curve.encode_field_be(&bundle.private_key).as_slice()
                );
            }
            other => panic!("expected recovered key, got {other:?}"),
        }
    }

    #[test]
    fn sweep_recovers_key_with_biased_window_off_the_front() {
        let curve = Curve::Secp256k1;
        let bias = NonceBias {
            size: 200,
            position: BiasPosition::Prefix,
            bias_type: BiasType::Zero,
        };
        let mut rng = ChaCha20Rng::seed_from_u64(11);
        let noise = synth_ecdsa_unbiased_bundle(curve, 4, &mut rng).unwrap();
        let biased = synth_ecdsa_bundle(curve, &bias, 4, &mut rng).unwrap();
        let mut sigs = sigs_from(&noise);
        sigs.extend(sigs_from(&biased));
        let pubkey = curve.sec1_compress(&biased.pubkey);

        let mut param = attack_param(&bias, 4, true, true, false);
        param.window_offsets = vec![0, 1, 2, 3, 4];
        param.window_ingest_offsets = vec![0, 1, 2, 3, 4];
        let mut job = ecdsa_job_with(pubkey, &param);
        job.job_id = "sweep-job".into();
        let resolved = resolved_one(&param, bias);

        let result = run_job_w(&job, curve, &sigs, &resolved);
        assert_eq!(result.attempts.len(), 1);
        assert_eq!(result.attempts[0].outcome, pb::Outcome::Success as i32);
        match &result.attempts[0].payload {
            Some(pb::attempt_result::Payload::RecoveredPrivateKey(k)) => assert_eq!(
                k.as_ref(),
                curve.encode_field_be(&biased.private_key).as_slice()
            ),
            other => panic!("expected recovered key, got {other:?}"),
        }
        assert_eq!(
            result.attempts[0].winning_offset, 4,
            "the biased window starts at offset 4"
        );
        assert_eq!(
            result.attempts[0].windows_tried, 5,
            "offsets 0..4 ran before success at 4"
        );
        assert_eq!(result.recovery_signatures.len(), 4);
        assert_eq!(
            result.recovery_signatures[0].r.as_ref(),
            curve.encode_field_be(&biased.samples[0].r).as_slice()
        );
    }

    #[test]
    fn sweep_reports_the_ingest_offset_not_the_array_offset() {
        let curve = Curve::Secp256k1;
        let bias = NonceBias {
            size: 200,
            position: BiasPosition::Prefix,
            bias_type: BiasType::Zero,
        };
        let mut rng = ChaCha20Rng::seed_from_u64(13);
        let noise = synth_ecdsa_unbiased_bundle(curve, 4, &mut rng).unwrap();
        let biased = synth_ecdsa_bundle(curve, &bias, 4, &mut rng).unwrap();
        let mut sigs = sigs_from(&noise);
        sigs.extend(sigs_from(&biased));
        let pubkey = curve.sec1_compress(&biased.pubkey);

        let mut param = attack_param(&bias, 4, true, true, false);
        param.window_offsets = vec![0, 4];
        param.window_ingest_offsets = vec![0, 50];
        let mut job = ecdsa_job_with(pubkey, &param);
        job.job_id = "sweep-spread".into();
        let resolved = resolved_one(&param, bias);

        let result = run_job_w(&job, curve, &sigs, &resolved);
        assert_eq!(result.attempts[0].outcome, pb::Outcome::Success as i32);
        assert_eq!(
            result.attempts[0].winning_offset, 50,
            "must report the ingest offset (50), not the array offset (4)"
        );
        assert_eq!(result.attempts[0].windows_tried, 2);
    }

    #[test]
    fn fleet_retries_babai_loop_and_recovers_via_run_job_w() {
        let curve = Curve::Secp256k1;
        let bias = NonceBias {
            size: 200,
            position: BiasPosition::Prefix,
            bias_type: BiasType::Zero,
        };
        let mut rng = ChaCha20Rng::seed_from_u64(0);
        let bundle = synth_ecdsa_bundle(curve, &bias, 4, &mut rng).unwrap();
        let sigs = sigs_from(&bundle);
        let pubkey = curve.sec1_compress(&bundle.pubkey);

        let mut param = attack_param(&bias, 4, true, true, false);
        param.reduction = "bkz".into();
        param.reduction_params = r#"{"block_size":20}"#.into();
        let mut job = ecdsa_job_with(pubkey, &param);
        job.job_id = "babai".into();
        let row = ParamsRow {
            bias,
            signature_count: 4,
            eliminate_alpha: true,
            reduction: "bkz".into(),
            reduction_params: json!({ "block_size": 20 }),
        };
        let resolved = vec![(param.clone(), Resolved::Params(row))];

        let result = run_job_w(&job, curve, &sigs, &resolved);
        assert_eq!(result.attempts.len(), 1);
        let a = &result.attempts[0];
        assert_eq!(
            a.outcome,
            pb::Outcome::Success as i32,
            "fleet must retry the babai loop and recover, not error"
        );
        match &a.payload {
            Some(pb::attempt_result::Payload::RecoveredPrivateKey(k)) => {
                assert_eq!(
                    k.as_ref(),
                    curve.encode_field_be(&bundle.private_key).as_slice()
                );
            }
            other => panic!("expected recovered key, got {other:?}"),
        }
    }

    fn offset_job_and_row(
        bundle: &tools::synth::EcdsaBundle,
        bias: NonceBias,
        signature_count: u32,
    ) -> (pb::AttackJob, Vec<(pb::AttackParam, Resolved)>) {
        let curve = Curve::Secp256k1;
        let pubkey = curve.sec1_compress(&bundle.pubkey);
        let param = attack_param(&bias, signature_count, false, false, false);
        let mut job = ecdsa_job_with(pubkey, &param);
        job.job_id = "job-offset".into();
        (job, resolved_one(&param, bias))
    }

    #[test]
    fn recovers_planted_zero_offset_key() {
        let curve = Curve::Secp256k1;
        let mut rng = ChaCha20Rng::seed_from_u64(0x0ff5e7);
        let bundle = synth_ecdsa_offset_bundle(curve, 64, 128, 4, &mut rng).unwrap();
        let sigs = sigs_from(&bundle);
        let bias = NonceBias {
            size: 128,
            position: BiasPosition::Offset(64),
            bias_type: BiasType::Zero,
        };
        let (job, resolved) = offset_job_and_row(&bundle, bias, 4);

        let result = run_job_w(&job, curve, &sigs, &resolved);
        assert_eq!(result.attempts.len(), 1);
        let a = &result.attempts[0];
        assert_eq!(
            a.outcome,
            pb::Outcome::Success as i32,
            "zero-offset EHNP dispatch must recover the planted key"
        );
        match &a.payload {
            Some(pb::attempt_result::Payload::RecoveredPrivateKey(k)) => assert_eq!(
                k.as_ref(),
                curve.encode_field_be(&bundle.private_key).as_slice()
            ),
            other => panic!("expected recovered key, got {other:?}"),
        }
    }

    #[test]
    fn recovers_planted_common_offset_key() {
        let curve = Curve::Secp256k1;
        let mut rng = ChaCha20Rng::seed_from_u64(0xc0ff5e7);
        let bundle = synth_ecdsa_offset_common_bundle(curve, 64, 128, 5, &mut rng).unwrap();
        let sigs = sigs_from(&bundle);
        let bias = NonceBias {
            size: 128,
            position: BiasPosition::Offset(64),
            bias_type: BiasType::Common,
        };
        let (job, resolved) = offset_job_and_row(&bundle, bias, 5);

        let result = run_job_w(&job, curve, &sigs, &resolved);
        assert_eq!(result.attempts.len(), 1);
        let a = &result.attempts[0];
        assert_eq!(
            a.outcome,
            pb::Outcome::Success as i32,
            "common-offset EHNP dispatch must recover the planted key"
        );
    }

    #[test]
    fn recovers_planted_schnorr_key() {
        let curve = Curve::Secp256k1;
        let bias = NonceBias {
            size: 200,
            position: BiasPosition::Prefix,
            bias_type: BiasType::Zero,
        };
        let mut rng = ChaCha20Rng::seed_from_u64(7);
        let bundle = synth_schnorr_bundle(curve, &bias, 4, true, &mut rng).unwrap();
        let pubkey = curve.encode_field_be(&bundle.pubkey_x);
        let sigs: Vec<FetchedSig> = bundle
            .samples
            .iter()
            .map(|s| FetchedSig {
                r: s.r.clone(),
                s: s.s.clone(),
                msg_hash: s.h.clone(),
            })
            .collect();

        let param = attack_param(&bias, 4, true, false, false);
        let row = ParamsRow {
            bias,
            signature_count: 4,
            eliminate_alpha: true,
            reduction: "flatter".into(),
            reduction_params: json!({}),
        };
        let job = pb::AttackJob {
            job_id: "job-schnorr".into(),
            pubkey: pubkey.into(),
            curve: pb::Curve::Secp256k1 as i32,
            algo: pb::Algo::Schnorr as i32,
            params: vec![param.clone()],
            signatures: Vec::new(),
            source: "test".into(),
        };
        let resolved = vec![(param, Resolved::Params(row))];

        let result = run_job_w(&job, curve, &sigs, &resolved);
        assert_eq!(result.attempts.len(), 1);
        let a = &result.attempts[0];
        assert_eq!(
            a.outcome,
            pb::Outcome::Success as i32,
            "schnorr x-only pubkey must decode and recover, got {:?}",
            a.payload,
        );
        match &a.payload {
            Some(pb::attempt_result::Payload::RecoveredPrivateKey(k)) => {
                assert_eq!(
                    k.as_ref(),
                    curve.encode_field_be(&bundle.private_key).as_slice()
                );
            }
            other => panic!("expected recovered key, got {other:?}"),
        }
    }

    #[test]
    fn recovers_planted_eddsa_key() {
        for (curve, proto_curve, bias_size) in [
            (EddsaCurve::Ed25519, pb::Curve::Edwards25519, 200u32),
            (EddsaCurve::Ed448, pb::Curve::Edwards448, 393u32),
        ] {
            let bias = NonceBias {
                size: bias_size,
                position: BiasPosition::Prefix,
                bias_type: BiasType::Zero,
            };
            let mut rng = ChaCha20Rng::seed_from_u64(0xedd5ad);
            let bundle = tools::synth::synth_eddsa_bundle(curve, &bias, 4, &mut rng).unwrap();
            let sigs: Vec<EddsaFetchedSig> = bundle
                .samples
                .iter()
                .zip(&bundle.r_encs)
                .map(|(s, r_enc)| EddsaFetchedSig {
                    r_enc: r_enc.clone(),
                    e: s.e.clone(),
                    s: s.s.clone(),
                })
                .collect();

            let param = attack_param(&bias, 4, true, true, false);
            let row = ParamsRow {
                bias,
                signature_count: 4,
                eliminate_alpha: true,
                reduction: "flatter".into(),
                reduction_params: json!({}),
            };
            let job = pb::AttackJob {
                job_id: "job-eddsa".into(),
                pubkey: bundle.pubkey_enc.clone().into(),
                curve: proto_curve as i32,
                algo: pb::Algo::Eddsa as i32,
                params: vec![param.clone()],
                signatures: Vec::new(),
                source: "test".into(),
            };
            let resolved = vec![(param, Resolved::Params(row))];

            let result = run_job(&job, &JobInput::Eddsa { curve, sigs }, &resolved);
            assert_eq!(result.attempts.len(), 1);
            let a = &result.attempts[0];
            assert_eq!(
                a.outcome,
                pb::Outcome::Success as i32,
                "{} EdDSA bundle must decode and recover, got {:?}",
                curve.canonical_name(),
                a.payload,
            );
            match &a.payload {
                Some(pb::attempt_result::Payload::RecoveredPrivateKey(k)) => {
                    assert_eq!(
                        k.as_ref(),
                        be_fixed(&bundle.secret_scalar, curve.encoding_len()).as_slice()
                    );
                }
                other => panic!("expected recovered key, got {other:?}"),
            }
        }
    }

    fn schnorr_sigs_from(bundle: &tools::synth::SchnorrBundle) -> Vec<FetchedSig> {
        bundle
            .samples
            .iter()
            .map(|s| FetchedSig {
                r: s.r.clone(),
                s: s.s.clone(),
                msg_hash: s.h.clone(),
            })
            .collect()
    }

    fn schnorr_job_with(pubkey_x: Vec<u8>, param: &pb::AttackParam) -> pb::AttackJob {
        pb::AttackJob {
            job_id: "job-schnorr".into(),
            pubkey: pubkey_x.into(),
            curve: pb::Curve::Secp256k1 as i32,
            algo: pb::Algo::Schnorr as i32,
            params: vec![param.clone()],
            signatures: Vec::new(),
            source: "test".into(),
        }
    }

    fn schnorr_offset_job_and_row(
        bundle: &tools::synth::SchnorrBundle,
        bias: NonceBias,
        signature_count: u32,
    ) -> (pb::AttackJob, Vec<(pb::AttackParam, Resolved)>) {
        let curve = Curve::Secp256k1;
        let pubkey = curve.encode_field_be(&bundle.pubkey_x);
        let param = attack_param(&bias, signature_count, false, false, false);
        let row = ParamsRow {
            bias,
            signature_count,
            eliminate_alpha: false,
            reduction: "flatter".into(),
            reduction_params: json!({}),
        };
        let job = pb::AttackJob {
            job_id: "job-schnorr-offset".into(),
            pubkey: pubkey.into(),
            curve: pb::Curve::Secp256k1 as i32,
            algo: pb::Algo::Schnorr as i32,
            params: vec![param.clone()],
            signatures: Vec::new(),
            source: "test".into(),
        };
        (job, vec![(param, Resolved::Params(row))])
    }

    #[test]
    fn recovers_planted_schnorr_zero_offset_key() {
        let curve = Curve::Secp256k1;
        let mut rng = ChaCha20Rng::seed_from_u64(0x5c4_0ff5e7);
        let bundle = synth_schnorr_offset_bundle(curve, 64, 128, 4, &mut rng).unwrap();
        let sigs = schnorr_sigs_from(&bundle);
        let bias = NonceBias {
            size: 128,
            position: BiasPosition::Offset(64),
            bias_type: BiasType::Zero,
        };
        let (job, resolved) = schnorr_offset_job_and_row(&bundle, bias, 4);

        let result = run_job_w(&job, curve, &sigs, &resolved);
        assert_eq!(result.attempts.len(), 1);
        let a = &result.attempts[0];
        assert_eq!(
            a.outcome,
            pb::Outcome::Success as i32,
            "schnorr zero-offset EHNP dispatch must recover the planted key, got {:?}",
            a.payload,
        );
        match &a.payload {
            Some(pb::attempt_result::Payload::RecoveredPrivateKey(k)) => assert_eq!(
                k.as_ref(),
                curve.encode_field_be(&bundle.private_key).as_slice()
            ),
            other => panic!("expected recovered key, got {other:?}"),
        }
    }

    #[test]
    fn recovers_planted_schnorr_common_offset_key() {
        let curve = Curve::Secp256k1;
        let mut rng = ChaCha20Rng::seed_from_u64(0x5c4_c0ff5e7);
        let bundle = synth_schnorr_offset_common_bundle(curve, 64, 128, 5, &mut rng).unwrap();
        let sigs = schnorr_sigs_from(&bundle);
        let bias = NonceBias {
            size: 128,
            position: BiasPosition::Offset(64),
            bias_type: BiasType::Common,
        };
        let (job, resolved) = schnorr_offset_job_and_row(&bundle, bias, 5);

        let result = run_job_w(&job, curve, &sigs, &resolved);
        assert_eq!(result.attempts.len(), 1);
        let a = &result.attempts[0];
        assert_eq!(
            a.outcome,
            pb::Outcome::Success as i32,
            "schnorr common-offset EHNP dispatch must recover the planted key, got {:?}",
            a.payload,
        );
    }

    #[test]
    fn offset_eliminate_alpha_is_rejected_at_dispatch_for_both_algos() {
        let curve = Curve::Secp256k1;
        let bias = NonceBias {
            size: 128,
            position: BiasPosition::Offset(64),
            bias_type: BiasType::Zero,
        };

        let mut rng = ChaCha20Rng::seed_from_u64(0xecd5_a0ff);
        let ecdsa_bundle = synth_ecdsa_offset_bundle(curve, 64, 128, 4, &mut rng).unwrap();
        let ecdsa_sigs = sigs_from(&ecdsa_bundle);
        let ecdsa_param = attack_param(&bias, 4, true, false, false);
        let ecdsa_row = ParamsRow {
            bias,
            signature_count: 4,
            eliminate_alpha: true,
            reduction: "flatter".into(),
            reduction_params: json!({}),
        };
        let ecdsa_job = pb::AttackJob {
            job_id: "job-ecdsa-offset-elim".into(),
            pubkey: curve.sec1_compress(&ecdsa_bundle.pubkey).into(),
            curve: pb::Curve::Secp256k1 as i32,
            algo: pb::Algo::Ecdsa as i32,
            params: vec![ecdsa_param.clone()],
            signatures: Vec::new(),
            source: "test".into(),
        };

        let mut rng = ChaCha20Rng::seed_from_u64(0x5c4_0ff5e7);
        let schnorr_bundle = synth_schnorr_offset_bundle(curve, 64, 128, 4, &mut rng).unwrap();
        let schnorr_sigs = schnorr_sigs_from(&schnorr_bundle);
        let schnorr_param = attack_param(&bias, 4, true, false, false);
        let schnorr_row = ParamsRow {
            bias,
            signature_count: 4,
            eliminate_alpha: true,
            reduction: "flatter".into(),
            reduction_params: json!({}),
        };
        let schnorr_job = pb::AttackJob {
            job_id: "job-schnorr-offset-elim".into(),
            pubkey: curve.encode_field_be(&schnorr_bundle.pubkey_x).into(),
            curve: pb::Curve::Secp256k1 as i32,
            algo: pb::Algo::Schnorr as i32,
            params: vec![schnorr_param.clone()],
            signatures: Vec::new(),
            source: "test".into(),
        };

        for (label, job, sigs, param, row) in [
            ("ecdsa", &ecdsa_job, &ecdsa_sigs, &ecdsa_param, &ecdsa_row),
            (
                "schnorr",
                &schnorr_job,
                &schnorr_sigs,
                &schnorr_param,
                &schnorr_row,
            ),
        ] {
            let resolved = vec![(param.clone(), Resolved::Params(row.clone()))];
            let result = run_job_w(job, curve, sigs, &resolved);
            assert_eq!(result.attempts.len(), 1);
            let a = &result.attempts[0];
            assert_eq!(
                a.outcome,
                pb::Outcome::Error as i32,
                "{label} offset eliminate_alpha=true must be rejected loud, not silently EHNP-recovered"
            );
            match &a.payload {
                Some(pb::attempt_result::Payload::ErrorMessage(msg)) => assert!(
                    msg.contains("eliminate_alpha=true is unsupported"),
                    "{label} error must name the offset eliminate_alpha rejection, got {msg:?}"
                ),
                other => panic!("{label}: expected an error message, got {other:?}"),
            }
        }
    }

    #[test]
    fn success_job_records_reduced_signature_set() {
        let curve = Curve::Secp256k1;
        let bias = NonceBias {
            size: 200,
            position: BiasPosition::Prefix,
            bias_type: BiasType::Zero,
        };
        let mut rng = ChaCha20Rng::seed_from_u64(7);
        let bundle = synth_ecdsa_bundle(curve, &bias, 4, &mut rng).unwrap();
        let mut sigs = sigs_from(&bundle);
        sigs.push(FetchedSig {
            r: BigUint::from(1u32),
            s: BigUint::from(1u32),
            msg_hash: BigUint::from(1u32),
        });
        let param = attack_param(&bias, 4, true, true, false);
        let job = ecdsa_job_with(curve.sec1_compress(&bundle.pubkey), &param);
        let resolved = resolved_one(&param, bias);

        let result = run_job_w(&job, curve, &sigs, &resolved);
        assert_eq!(
            result.attempts[0].outcome,
            pb::Outcome::Success as i32,
            "expected SUCCESS"
        );
        assert_eq!(result.recovery_signatures.len(), 4);
        let fw = curve.field_bytes();
        for (sig_ref, sample) in result.recovery_signatures.iter().zip(&bundle.samples) {
            assert_eq!(sig_ref.r.len(), fw, "r must be field-width big-endian");
            assert_eq!(
                sig_ref.msg_hash.len(),
                fw,
                "msg_hash must be field-width big-endian"
            );
            assert_eq!(BigUint::from_bytes_be(&sig_ref.r), sample.r, "r identity");
            assert_eq!(
                BigUint::from_bytes_be(&sig_ref.msg_hash),
                sample.h,
                "msg_hash identity"
            );
        }
    }

    #[test]
    fn no_success_records_no_signatures() {
        let curve = Curve::Secp256k1;
        let mut rng = ChaCha20Rng::seed_from_u64(1);
        let bias = NonceBias {
            size: 200,
            position: BiasPosition::Prefix,
            bias_type: BiasType::Zero,
        };
        let bundle = synth_ecdsa_bundle(curve, &bias, 2, &mut rng).unwrap();
        let param = attack_param(&bias, 2, true, true, false);
        let job = ecdsa_job_with(curve.sec1_compress(&bundle.pubkey), &param);
        let resolved = vec![(param, Resolved::Failed("not found".into()))];

        let result = run_job_w(&job, curve, &sigs_from(&bundle), &resolved);
        assert_eq!(result.attempts[0].outcome, pb::Outcome::Error as i32);
        assert!(
            result.recovery_signatures.is_empty(),
            "no SUCCESS => no recovery signatures",
        );
    }

    #[test]
    fn error_job_result_emits_one_error_attempt_per_param() {
        let p1 = attack_param(
            &NonceBias {
                size: 200,
                position: BiasPosition::Prefix,
                bias_type: BiasType::Zero,
            },
            4,
            true,
            false,
            true,
        );
        let p2 = attack_param(
            &NonceBias {
                size: 160,
                position: BiasPosition::Suffix,
                bias_type: BiasType::Common,
            },
            8,
            true,
            false,
            true,
        );
        let job = pb::AttackJob {
            job_id: "job-err".into(),
            pubkey: vec![0x02; 33].into(),
            curve: pb::Curve::Secp256k1 as i32,
            algo: pb::Algo::Ecdsa as i32,
            params: vec![p1.clone(), p2.clone()],
            signatures: Vec::new(),
            source: "ethereum".into(),
        };
        let result = error_job_result(&job, "dispatch panicked: boom");
        assert_eq!(result.job_id, "job-err");
        assert_eq!(result.pubkey.as_ref(), &[0x02; 33]);
        assert_eq!(result.curve, pb::Curve::Secp256k1 as i32);
        assert_eq!(result.algo, pb::Algo::Ecdsa as i32);
        assert_eq!(result.source, "ethereum");
        assert_eq!(result.attempts.len(), 2);
        for (attempt, param) in result.attempts.iter().zip([&p1, &p2]) {
            assert_eq!(attempt.bias_type, param.bias_type);
            assert_eq!(attempt.bias_position, param.bias_position);
            assert_eq!(attempt.bias_size, param.bias_size);
            assert_eq!(attempt.signature_count, param.signature_count);
            assert_eq!(attempt.normalized, param.normalized);
            assert_eq!(attempt.outcome, pb::Outcome::Error as i32);
            assert!(
                attempt.completed_at_ms > 0,
                "completed_at_ms must be positive"
            );
            match &attempt.payload {
                Some(pb::attempt_result::Payload::ErrorMessage(m)) => {
                    assert_eq!(m, "dispatch panicked: boom");
                }
                other => panic!("expected an error message, got {other:?}"),
            }
        }
    }

    #[test]
    fn oversize_signature_count_is_rejected_before_lattice_build() {
        let curve = Curve::Secp256k1;
        let bias = NonceBias {
            size: 200,
            position: BiasPosition::Prefix,
            bias_type: BiasType::Zero,
        };
        let mut rng = ChaCha20Rng::seed_from_u64(7);
        let bundle = synth_ecdsa_bundle(curve, &bias, 4, &mut rng).unwrap();
        let sigs = sigs_from(&bundle);

        let over = MAX_SIGNATURE_COUNT + 1;
        let param = attack_param(&bias, over, true, true, false);
        let job = ecdsa_job_with(curve.sec1_compress(&bundle.pubkey), &param);
        let resolved = resolved_one(&param, bias);

        let result = run_job_w(&job, curve, &sigs, &resolved);
        assert_eq!(result.attempts.len(), 1);
        let a = &result.attempts[0];
        assert_eq!(
            a.outcome,
            pb::Outcome::Error as i32,
            "an over-cap signature_count must be a loud ERROR, not a build/OOM"
        );
        match &a.payload {
            Some(pb::attempt_result::Payload::ErrorMessage(msg)) => assert!(
                msg.contains("signature_count") && msg.contains("exceeds"),
                "error must name the signature_count cap, got {msg:?}"
            ),
            other => panic!("expected the cap error message, got {other:?}"),
        }
        assert!(result.recovery_signatures.is_empty());
    }

    #[test]
    fn count_within_cap_still_runs() {
        let curve = Curve::Secp256k1;
        let bias = NonceBias {
            size: 200,
            position: BiasPosition::Prefix,
            bias_type: BiasType::Zero,
        };
        let mut rng = ChaCha20Rng::seed_from_u64(7);
        let bundle = synth_ecdsa_bundle(curve, &bias, 4, &mut rng).unwrap();
        let sigs = sigs_from(&bundle);
        let param = attack_param(&bias, 4, true, true, false);
        let job = ecdsa_job_with(curve.sec1_compress(&bundle.pubkey), &param);
        let resolved = resolved_one(&param, bias);

        let result = run_job_w(&job, curve, &sigs, &resolved);
        assert_eq!(
            result.attempts[0].outcome,
            pb::Outcome::Success as i32,
            "a normal count must run and recover — the guard must not break it"
        );
    }

    #[test]
    fn failed_resolution_is_error_attempt() {
        let curve = Curve::Secp256k1;
        let mut rng = ChaCha20Rng::seed_from_u64(1);
        let bias = NonceBias {
            size: 200,
            position: BiasPosition::Prefix,
            bias_type: BiasType::Zero,
        };
        let bundle = synth_ecdsa_bundle(curve, &bias, 2, &mut rng).unwrap();
        let param = attack_param(&bias, 2, true, false, false);
        let job = pb::AttackJob {
            job_id: "job-2".into(),
            pubkey: curve.sec1_compress(&bundle.pubkey).into(),
            curve: pb::Curve::Secp256k1 as i32,
            algo: pb::Algo::Ecdsa as i32,
            params: vec![param.clone()],
            signatures: Vec::new(),
            source: "test".into(),
        };
        let resolved = vec![(param, Resolved::Failed("not found".into()))];
        let result = run_job_w(&job, curve, &sigs_from(&bundle), &resolved);
        assert_eq!(result.attempts.len(), 1);
        assert_eq!(result.attempts[0].outcome, pb::Outcome::Error as i32);
    }

    #[test]
    fn zero_job_recovers_with_obeyed_centering_false() {
        let curve = Curve::Secp256k1;
        let bias = NonceBias {
            size: 12,
            position: BiasPosition::Prefix,
            bias_type: BiasType::Zero,
        };
        let mut rng = ChaCha20Rng::seed_from_u64(0);
        let mut bundle = synth_ecdsa_bundle(curve, &bias, 24, &mut rng).unwrap();
        let flipped = canonicalise_low_s(curve, &mut bundle);
        assert!(
            flipped > 0 && flipped < bundle.samples.len(),
            "bundle must be mixed-orientation for the border witness, flipped={flipped}",
        );
        let sigs = sigs_from(&bundle);
        let param = attack_param(&bias, 24, true, false, false);
        let job = ecdsa_job_with(curve.sec1_compress(&bundle.pubkey), &param);
        let resolved = resolved_one(&param, bias);

        let result = run_job_w(&job, curve, &sigs, &resolved);
        assert_eq!(result.attempts.len(), 1);
        let a = &result.attempts[0];
        assert_eq!(
            a.outcome,
            pb::Outcome::Success as i32,
            "zero cell must recover at the border (dispatch obeys centering=false)",
        );
        match &a.payload {
            Some(pb::attempt_result::Payload::RecoveredPrivateKey(k)) => {
                assert_eq!(
                    k.as_ref(),
                    curve.encode_field_be(&bundle.private_key).as_slice()
                );
            }
            other => panic!("expected recovered key, got {other:?}"),
        }
    }

    #[test]
    fn low_s_common_recovers_via_orientation_bruteforce() {
        let curve = Curve::Secp256k1;
        let bias = NonceBias {
            size: 200,
            position: BiasPosition::Prefix,
            bias_type: BiasType::Common,
        };
        let bundle = (0u64..50)
            .find_map(|seed| {
                let mut rng = ChaCha20Rng::seed_from_u64(seed);
                let mut b = synth_ecdsa_bundle(curve, &bias, 3, &mut rng).ok()?;
                let flipped = canonicalise_low_s(curve, &mut b);
                (flipped == 1 || flipped == 2).then_some(b)
            })
            .expect("a mixed-orientation count=3 low_s common bundle");
        let sigs = sigs_from(&bundle);
        let pubkey = curve.sec1_compress(&bundle.pubkey);

        let raw_param = attack_param(&bias, 3, true, false, false);
        let raw = run_job_w(
            &ecdsa_job_with(pubkey.clone(), &raw_param),
            curve,
            &sigs,
            &resolved_one(&raw_param, bias),
        );
        assert_ne!(
            raw.attempts[0].outcome,
            pb::Outcome::Success as i32,
            "as-is build must not recover a mixed-orientation low_s common bundle",
        );

        let low_param = attack_param(&bias, 3, true, false, true);
        let low = run_job_w(
            &ecdsa_job_with(pubkey, &low_param),
            curve,
            &sigs,
            &resolved_one(&low_param, bias),
        );
        assert_eq!(
            low.attempts[0].outcome,
            pb::Outcome::Success as i32,
            "orientation brute-force must recover the planted key",
        );
        match &low.attempts[0].payload {
            Some(pb::attempt_result::Payload::RecoveredPrivateKey(k)) => {
                assert_eq!(
                    k.as_ref(),
                    curve.encode_field_be(&bundle.private_key).as_slice()
                );
            }
            other => panic!("expected recovered key, got {other:?}"),
        }

        assert_eq!(low.recovery_signatures.len(), 3);
        for (sig_ref, sample) in low.recovery_signatures.iter().zip(&bundle.samples) {
            assert_eq!(BigUint::from_bytes_be(&sig_ref.r), sample.r, "r identity");
            assert_eq!(
                BigUint::from_bytes_be(&sig_ref.msg_hash),
                sample.h,
                "msg_hash identity"
            );
        }
        assert!(
            raw.recovery_signatures.is_empty(),
            "a failed build records no signatures"
        );
    }

    #[test]
    fn schnorr_common_recovers_via_orientation_bruteforce() {
        let curve = Curve::Secp256k1;
        let bias = NonceBias {
            size: 200,
            position: BiasPosition::Prefix,
            bias_type: BiasType::Common,
        };
        let asis_param = attack_param(&bias, 3, true, false, false);
        let bundle = (0u64..50)
            .find_map(|seed| {
                let mut rng = ChaCha20Rng::seed_from_u64(seed);
                let b = synth_schnorr_bundle(curve, &bias, 3, true, &mut rng).ok()?;
                let pubkey = curve.encode_field_be(&b.pubkey_x);
                let asis = run_job_w(
                    &schnorr_job_with(pubkey, &asis_param),
                    curve,
                    &schnorr_sigs_from(&b),
                    &resolved_one(&asis_param, bias),
                );
                (asis.attempts[0].outcome != pb::Outcome::Success as i32).then_some(b)
            })
            .expect("a mixed-orientation count=3 even-Y schnorr common bundle");
        let sigs = schnorr_sigs_from(&bundle);
        let pubkey = curve.encode_field_be(&bundle.pubkey_x);

        let param = attack_param(&bias, 3, true, false, true);
        let out = run_job_w(
            &schnorr_job_with(pubkey, &param),
            curve,
            &sigs,
            &resolved_one(&param, bias),
        );
        assert_eq!(
            out.attempts[0].outcome,
            pb::Outcome::Success as i32,
            "the Schnorr orientation brute-force must recover the planted even-Y key",
        );
        match &out.attempts[0].payload {
            Some(pb::attempt_result::Payload::RecoveredPrivateKey(k)) => assert_eq!(
                k.as_ref(),
                curve.encode_field_be(&bundle.private_key).as_slice()
            ),
            other => panic!("expected recovered key, got {other:?}"),
        }
    }

    #[test]
    fn schnorr_raw_common_recovers_despite_reconcile_flag() {
        let curve = Curve::Secp256k1;
        let bias = NonceBias {
            size: 200,
            position: BiasPosition::Prefix,
            bias_type: BiasType::Common,
        };
        let mut rng = ChaCha20Rng::seed_from_u64(11);
        let bundle = synth_schnorr_bundle(curve, &bias, 3, false, &mut rng).unwrap();
        let sigs = schnorr_sigs_from(&bundle);
        let pubkey = curve.encode_field_be(&bundle.pubkey_x);

        let param = attack_param(&bias, 3, true, false, true);
        let out = run_job_w(
            &schnorr_job_with(pubkey, &param),
            curve,
            &sigs,
            &resolved_one(&param, bias),
        );
        assert_eq!(
            out.attempts[0].outcome,
            pb::Outcome::Success as i32,
            "a raw schnorr bundle marked reconcile_orientation must still recover",
        );
        match &out.attempts[0].payload {
            Some(pb::attempt_result::Payload::RecoveredPrivateKey(k)) => assert_eq!(
                k.as_ref(),
                curve.encode_field_be(&bundle.private_key).as_slice()
            ),
            other => panic!("expected recovered key, got {other:?}"),
        }
    }

    #[test]
    fn ecdsa_raw_common_recovers_despite_reconcile_flag() {
        let curve = Curve::Secp256k1;
        let bias = NonceBias {
            size: 200,
            position: BiasPosition::Prefix,
            bias_type: BiasType::Common,
        };
        let mut rng = ChaCha20Rng::seed_from_u64(13);
        let bundle = synth_ecdsa_bundle(curve, &bias, 3, &mut rng).unwrap();
        let sigs = sigs_from(&bundle);
        let pubkey = curve.sec1_compress(&bundle.pubkey);

        let param = attack_param(&bias, 3, true, false, true);
        let out = run_job_w(
            &ecdsa_job_with(pubkey, &param),
            curve,
            &sigs,
            &resolved_one(&param, bias),
        );
        assert_eq!(
            out.attempts[0].outcome,
            pb::Outcome::Success as i32,
            "a raw ecdsa bundle marked reconcile_orientation must still recover",
        );
        match &out.attempts[0].payload {
            Some(pb::attempt_result::Payload::RecoveredPrivateKey(k)) => assert_eq!(
                k.as_ref(),
                curve.encode_field_be(&bundle.private_key).as_slice()
            ),
            other => panic!("expected recovered key, got {other:?}"),
        }
    }

    #[test]
    fn schnorr_oriented_rejects_mismatched_flip_len() {
        let curve = Curve::Secp256k1;
        let bias = NonceBias {
            size: 200,
            position: BiasPosition::Prefix,
            bias_type: BiasType::Common,
        };
        let mut rng = ChaCha20Rng::seed_from_u64(3);
        let bundle = synth_schnorr_bundle(curve, &bias, 3, true, &mut rng).unwrap();
        let opts = HnpOptions {
            centering: false,
            eliminate_alpha: true,
        };
        let res = build_schnorr_hnp_oriented(
            curve,
            &bundle.samples,
            &bundle.pubkey_x,
            &bias,
            opts,
            &[false, false],
        );
        assert!(matches!(res, Err(HnpError::FlipMaskLengthMismatch)));
    }

    #[test]
    fn orientation_bruteforce_is_cost_bounded() {
        use num_bigint::BigInt;
        use std::cell::Cell;

        struct CountingReducer {
            inner: lattice_ffi::FlatterReducer,
            builds: Cell<usize>,
        }
        impl hnp::Reducer for CountingReducer {
            fn reduce(&self, basis: &[Vec<BigInt>]) -> Result<Vec<Vec<BigInt>>, hnp::ReduceError> {
                self.builds.set(self.builds.get() + 1);
                self.inner.reduce(basis)
            }
        }

        let curve = Curve::Secp256k1;
        let bias = NonceBias {
            size: 200,
            position: BiasPosition::Prefix,
            bias_type: BiasType::Common,
        };
        let bundle = (0u64..50)
            .find_map(|seed| {
                let mut rng = ChaCha20Rng::seed_from_u64(seed);
                let mut b = synth_ecdsa_bundle(curve, &bias, 3, &mut rng).ok()?;
                let f = canonicalise_low_s(curve, &mut b);
                (f == 1 || f == 2).then_some(b)
            })
            .expect("a mixed-orientation count=3 low_s common bundle");
        let n = curve.order();
        let samples = bundle.samples.clone();
        let amb: Vec<usize> = (0..samples.len())
            .filter(|&i| &samples[i].s * 2u32 < n)
            .collect();
        assert_eq!(
            amb.len(),
            3,
            "a fully-canonicalised count=3 bundle is all-ambiguous"
        );

        let reducer = CountingReducer {
            inner: lattice_ffi::FlatterReducer { rhf: None },
            builds: Cell::new(0),
        };
        let opts = HnpOptions {
            centering: false,
            eliminate_alpha: true,
        };
        let mut orientation = Vec::new();
        let out = solve_ecdsa_low_s_common(
            curve,
            &samples,
            &amb,
            &n,
            &reducer,
            &bias,
            opts,
            &bundle.pubkey,
            &mut orientation,
        )
        .expect("brute-force runs");
        assert_eq!(
            out,
            Outcome::Success(bundle.private_key.clone()),
            "must recover"
        );
        assert_eq!(
            orientation.len(),
            samples.len(),
            "mask is parallel to the samples/window"
        );
        let mut oriented = samples.clone();
        for (i, &flip) in orientation.iter().enumerate() {
            if flip {
                oriented[i].s = &n - &oriented[i].s;
            }
        }
        let inst = build_ecdsa_hnp(curve, &oriented, &bias, opts).expect("build from mask");
        let replay = solve_ecdsa(&inst, &reducer, curve, &bundle.pubkey).expect("replay solve");
        assert_eq!(
            replay,
            Outcome::Success(bundle.private_key.clone()),
            "the recorded orientation mask positionally reproduces the recovery"
        );
        assert!(
            reducer.builds.get() <= 1 << amb.len(),
            "performed {} builds, cap is 2^{} = {}",
            reducer.builds.get(),
            amb.len(),
            1 << amb.len(),
        );
    }
}
