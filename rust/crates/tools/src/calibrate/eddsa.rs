use curve_ops::eddsa::EddsaCurve;
use hnp::ehnp::{build_eddsa_ehnp_common_offset, build_eddsa_ehnp_zero_offset, solve_eddsa_ehnp};
use hnp::{
    build_eddsa_hnp, centering_for, solve_eddsa, BiasPosition, BiasType, HnpOptions, NonceBias,
    Outcome,
};
use rand::{Rng, SeedableRng};
use rand_chacha::ChaCha20Rng;

use super::cli::CalibrateArgs;
use super::{ceil_to, invert_loss, offset_of, print_summary, write_records, LossRecord};
use crate::cellargs::{
    offset_bias_type, parse_bias_class, resolve_decimals, resolve_eliminate_alpha,
    resolve_reduction, ALL_BIAS_CLASSES,
};
use crate::error::TuneError;
use crate::reduction::ReductionSpec;
use crate::search::count_floor;
use crate::synth::{
    synth_eddsa_bundle, synth_eddsa_offset_bundle, synth_eddsa_offset_common_bundle,
};
use crate::units::cell_seed;

#[derive(Debug, Clone)]
struct EddsaPlan {
    curves: Vec<EddsaCurve>,
    bias_classes: Vec<(BiasType, BiasPosition)>,
    min_bias: u32,
    reduction: ReductionSpec,
    eliminate_alpha: bool,
    trials: u32,
    success_threshold: u32,
    seed: u64,
    decimals: u32,
    out: Option<std::path::PathBuf>,
}

struct EddsaCellConfig {
    curve: EddsaCurve,
    bias_type: BiasType,
    bias_position: BiasPosition,
    reduction: ReductionSpec,
    eliminate_alpha: bool,
    trials: u32,
    success_threshold: u32,
}

fn eddsa_nbits(curve: EddsaCurve) -> u32 {
    curve.order().bits() as u32
}

pub fn run(args: &CalibrateArgs) -> Result<(), TuneError> {
    let plan = resolve(args)?;
    let total = plan.curves.len() * plan.bias_classes.len();

    let mut records: Vec<LossRecord> = Vec::new();
    let mut failures: Vec<String> = Vec::new();
    let mut group = 0usize;

    for &curve in &plan.curves {
        let nbits = eddsa_nbits(curve);
        for &(bias_type, bias_position) in &plan.bias_classes {
            let config = EddsaCellConfig {
                curve,
                bias_type,
                bias_position,
                reduction: plan.reduction.clone(),
                eliminate_alpha: plan.eliminate_alpha,
                trials: plan.trials,
                success_threshold: plan.success_threshold,
            };
            let seed = cell_seed(plan.seed, group, plan.min_bias, false);
            let label = cell_label(curve, bias_type, bias_position, plan.min_bias);

            match min_signature_count(&config, plan.min_bias, seed)? {
                Some(count) => match invert_loss(plan.min_bias, nbits, bias_type, count) {
                    Ok(loss) => records.push(LossRecord {
                        curve: curve.canonical_name().to_string(),
                        algo: "EDDSA".to_string(),
                        bias_type: bias_type.canonical_name().to_string(),
                        bias_position: bias_position.canonical_name().to_string(),
                        normalized: false,
                        bias_loss: ceil_to(loss, plan.decimals),
                        points: 1,
                        bias_offset: offset_of(bias_position),
                    }),
                    Err(reason) => failures.push(format!("{label}: {reason}")),
                },
                None => failures.push(format!(
                    "{label}: no count <= nbits ({nbits}) recovered {}/{} of trials",
                    plan.success_threshold, plan.trials
                )),
            }
            group += 1;
        }
    }

    write_records(&plan.out, &records)?;
    print_summary(
        "EDDSA",
        plan.reduction.name(),
        plan.trials,
        plan.success_threshold,
        plan.min_bias,
        &records,
    );

    if !failures.is_empty() {
        eprintln!(
            "FAILED {} of {} cell(s) (raise that cell's --min-bias and rerun):",
            failures.len(),
            total
        );
        for f in &failures {
            eprintln!("  {f}");
        }
        return Err(TuneError::CalibrationFailed {
            failed: failures.len(),
            total,
        });
    }
    Ok(())
}

fn min_signature_count(
    config: &EddsaCellConfig,
    bias_size: u32,
    seed: u64,
) -> Result<Option<u32>, TuneError> {
    let nbits = eddsa_nbits(config.curve);
    let mut count = count_floor(config.bias_type).max(nbits.div_ceil(bias_size));
    while count <= nbits {
        if trials_at_count(config, bias_size, count, seed)?.0 {
            return Ok(Some(count));
        }
        count += 1;
    }
    Ok(None)
}

fn trials_at_count(
    config: &EddsaCellConfig,
    bias_size: u32,
    count: u32,
    seed: u64,
) -> Result<(bool, usize), TuneError> {
    let slack = config.trials - config.success_threshold;
    let mut failures = 0u32;
    let mut successes = 0u32;
    let mut ran = 0usize;
    for trial in 0..config.trials {
        if failures > slack {
            break;
        }
        let trial_seed = seed
            ^ (count as u64).wrapping_mul(0x9E37_79B9_7F4A_7C15)
            ^ (trial as u64).wrapping_mul(0xD1B5_4A32_D192_ED03);
        let mut rng = ChaCha20Rng::seed_from_u64(trial_seed);
        let reducer = config.reduction.to_reducer();
        if run_trial(config, count, bias_size, reducer.as_ref(), &mut rng)? {
            successes += 1;
        } else {
            failures += 1;
        }
        ran += 1;
    }
    Ok((successes >= config.success_threshold, ran))
}

fn run_trial(
    config: &EddsaCellConfig,
    count: u32,
    bias_size: u32,
    reducer: &dyn hnp::Reducer,
    rng: &mut impl Rng,
) -> Result<bool, TuneError> {
    let recovered = match config.bias_position {
        BiasPosition::Offset(offset) => {
            let bundle = match config.bias_type {
                BiasType::Zero => {
                    synth_eddsa_offset_bundle(config.curve, offset, bias_size, count as usize, rng)?
                }
                BiasType::Common => synth_eddsa_offset_common_bundle(
                    config.curve,
                    offset,
                    bias_size,
                    count as usize,
                    rng,
                )?,
            };
            let inst = match config.bias_type {
                BiasType::Zero => {
                    build_eddsa_ehnp_zero_offset(config.curve, &bundle.samples, offset, bias_size)?
                }
                BiasType::Common => build_eddsa_ehnp_common_offset(
                    config.curve,
                    &bundle.samples,
                    offset,
                    bias_size,
                )?,
            };
            let out = solve_eddsa_ehnp(&inst, reducer, config.curve, &bundle.pubkey_enc)?;
            matches!(out, Outcome::Success(ref k) if *k == bundle.secret_scalar)
        }
        BiasPosition::Prefix | BiasPosition::Suffix => {
            let bias = NonceBias {
                size: bias_size,
                position: config.bias_position,
                bias_type: config.bias_type,
            };
            let opts = HnpOptions {
                centering: centering_for(config.bias_type, config.bias_position, false),
                eliminate_alpha: config.eliminate_alpha,
            };
            let bundle = synth_eddsa_bundle(config.curve, &bias, count as usize, rng)?;
            let inst = build_eddsa_hnp(config.curve, &bundle.samples, &bias, opts)?;
            let out = solve_eddsa(&inst, reducer, config.curve, &bundle.pubkey_enc)?;
            matches!(out, Outcome::Success(ref k) if *k == bundle.secret_scalar)
        }
    };
    Ok(recovered)
}

fn resolve(args: &CalibrateArgs) -> Result<EddsaPlan, TuneError> {
    let curves = resolve_curves(&args.curve)?;

    if args.normalized {
        return Err(TuneError::InvalidValue(
            "EdDSA is raw-only (no normalized/even-Y dimension); use --no-normalized".to_string(),
        ));
    }
    if !args.no_normalized {
        return Err(TuneError::NormalizationRequired);
    }

    let reduction = resolve_reduction(
        &args.reduction,
        args.rhf,
        args.delta,
        args.eta,
        args.block_size,
        args.max_loops,
        args.precision,
    )?;

    if args.trials < 1 {
        return Err(TuneError::InvalidValue("--trials must be >= 1".to_string()));
    }
    let success_threshold =
        super::cli::resolve_success_threshold(args.success_threshold, args.trials)?;

    validate_min_bias(args.min_bias, &curves)?;

    let offset_class = args.bias_class.as_deref().and_then(offset_bias_type);
    let offsets = resolve_offsets(
        args.offset_steps,
        &args.offsets,
        offset_class,
        args.min_bias,
        &curves,
    )?;
    let bias_classes = resolve_bias_classes(
        &args.bias_class,
        offset_class,
        &offsets,
        &curves,
        args.min_bias,
    )?;
    let eliminate_alpha = resolve_eliminate_alpha(args.eliminate_alpha, offset_class.is_some())?;
    let decimals = resolve_decimals(args.decimals)?;

    Ok(EddsaPlan {
        curves,
        bias_classes,
        min_bias: args.min_bias,
        reduction,
        eliminate_alpha,
        trials: args.trials,
        success_threshold,
        seed: args.seed,
        decimals,
        out: args.out.clone(),
    })
}

fn resolve_curves(flag: &Option<String>) -> Result<Vec<EddsaCurve>, TuneError> {
    match flag {
        Some(name) => EddsaCurve::from_canonical_name(name)
            .map(|c| vec![c])
            .ok_or_else(|| TuneError::UnknownCurve(name.clone())),
        None => Ok(EddsaCurve::ALL.to_vec()),
    }
}

fn validate_min_bias(min_bias: u32, curves: &[EddsaCurve]) -> Result<(), TuneError> {
    if min_bias < 1 {
        return Err(TuneError::InvalidValue(
            "--min-bias must be >= 1".to_string(),
        ));
    }
    for &c in curves {
        let nbits = eddsa_nbits(c);
        if min_bias >= nbits {
            return Err(TuneError::InvalidValue(format!(
                "--min-bias {} must be < {} (nbits of {})",
                min_bias,
                nbits,
                c.canonical_name()
            )));
        }
    }
    Ok(())
}

fn resolve_offsets(
    offset_steps: Option<u32>,
    offsets: &[u32],
    offset_class: Option<BiasType>,
    min_bias: u32,
    curves: &[EddsaCurve],
) -> Result<Vec<u32>, TuneError> {
    let Some(step) = offset_steps else {
        return Ok(offsets.to_vec());
    };
    if !offsets.is_empty() {
        return Err(TuneError::InvalidValue(
            "--offsets and --offset-steps are mutually exclusive".to_string(),
        ));
    }
    if offset_class.is_none() {
        return Err(TuneError::InvalidValue(
            "--offset-steps is only valid with an offset bias class ({zero,common}-offset)"
                .to_string(),
        ));
    }
    if step < 1 {
        return Err(TuneError::InvalidValue(
            "--offset-steps must be >= 1".to_string(),
        ));
    }
    let max_offset = curves
        .iter()
        .map(|c| eddsa_nbits(*c).saturating_sub(min_bias).saturating_sub(1))
        .min()
        .unwrap_or(0);
    Ok((1..)
        .map(|k| k * step)
        .take_while(|&o| o <= max_offset)
        .collect())
}

fn validate_offset(o: u32, min_bias: u32, curves: &[EddsaCurve]) -> Result<(), TuneError> {
    if o < 1 {
        return Err(TuneError::InvalidOffset(format!(
            "offset {o} must be >= 1 (offset 0 is a suffix bias)"
        )));
    }
    for &c in curves {
        let nbits = eddsa_nbits(c);
        if o + min_bias >= nbits {
            return Err(TuneError::InvalidOffset(format!(
                "offset {o} + --min-bias {min_bias} must be < {nbits} (nbits of {})",
                c.canonical_name()
            )));
        }
    }
    Ok(())
}

fn resolve_bias_classes(
    bias_class: &Option<String>,
    offset_class: Option<BiasType>,
    offsets: &[u32],
    curves: &[EddsaCurve],
    min_bias: u32,
) -> Result<Vec<(BiasType, BiasPosition)>, TuneError> {
    match offset_class {
        Some(bias_type) => {
            if offsets.is_empty() {
                return Err(TuneError::OffsetsRequired);
            }
            let mut classes = Vec::with_capacity(offsets.len());
            for &o in offsets {
                validate_offset(o, min_bias, curves)?;
                classes.push((bias_type, BiasPosition::Offset(o)));
            }
            Ok(classes)
        }
        None => {
            if !offsets.is_empty() {
                return Err(TuneError::OffsetsNotAllowed);
            }
            match bias_class {
                Some(s) => Ok(vec![parse_bias_class(s)?]),
                None => Ok(ALL_BIAS_CLASSES.to_vec()),
            }
        }
    }
}

fn cell_label(
    curve: EddsaCurve,
    bias_type: BiasType,
    bias_position: BiasPosition,
    min_bias: u32,
) -> String {
    let pos = match offset_of(bias_position) {
        Some(o) => format!("offset-{o}"),
        None => bias_position.canonical_name().to_string(),
    };
    format!(
        "{} EDDSA {}-{} raw min_bias={}",
        curve.canonical_name(),
        bias_type.canonical_name(),
        pos,
        min_bias
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::Parser;
    use std::fs;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn cell(
        curve: EddsaCurve,
        bias_type: BiasType,
        bias_position: BiasPosition,
    ) -> EddsaCellConfig {
        EddsaCellConfig {
            curve,
            bias_type,
            bias_position,
            reduction: ReductionSpec::Flatter { rhf: None },
            eliminate_alpha: !matches!(bias_position, BiasPosition::Offset(_)),
            trials: 1,
            success_threshold: 1,
        }
    }

    #[test]
    fn min_signature_count_recovers_ed25519_zero_prefix() {
        let count = min_signature_count(
            &cell(EddsaCurve::Ed25519, BiasType::Zero, BiasPosition::Prefix),
            200,
            0,
        )
        .unwrap()
        .expect("a comfortable Ed25519 leak recovers within nbits");
        assert!(count >= 2, "needs at least the HNP floor, got {count}");
    }

    #[test]
    fn min_signature_count_recovers_ed25519_zero_offset() {
        let count = min_signature_count(
            &cell(
                EddsaCurve::Ed25519,
                BiasType::Zero,
                BiasPosition::Offset(64),
            ),
            128,
            0,
        )
        .unwrap()
        .expect("an Ed25519 zero-offset middle leak recovers within nbits");
        assert!(count >= 2);
    }

    #[test]
    fn min_signature_count_recovers_ed25519_common_offset() {
        let count = min_signature_count(
            &cell(
                EddsaCurve::Ed25519,
                BiasType::Common,
                BiasPosition::Offset(64),
            ),
            128,
            0,
        )
        .unwrap()
        .expect("an Ed25519 common-offset middle leak recovers within nbits");
        assert!(count >= 3, "common needs at least the common floor");
    }

    fn temp_out(tag: &str) -> std::path::PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        std::env::temp_dir().join(format!("calibrate_eddsa_{tag}_{nanos}.jsonl"))
    }

    #[test]
    fn run_emits_an_eddsa_record() {
        let out = temp_out("run");
        let args = CalibrateArgs::try_parse_from([
            "calibrate",
            "--algo",
            "EDDSA",
            "--curve",
            "edwards25519",
            "--bias-class",
            "zero-prefix",
            "--min-bias",
            "200",
            "--reduction",
            "flatter",
            "--no-normalized",
            "--trials",
            "1",
            "--out",
            out.to_str().unwrap(),
        ])
        .unwrap();

        run(&args).unwrap();

        let text = fs::read_to_string(&out).unwrap();
        let lines: Vec<&str> = text.lines().filter(|l| !l.trim().is_empty()).collect();
        assert_eq!(lines.len(), 1, "one cell → one record");
        let v: serde_json::Value = serde_json::from_str(lines[0]).unwrap();
        assert_eq!(v["curve"], "edwards25519");
        assert_eq!(v["algo"], "EDDSA");
        assert_eq!(v["bias_type"], "zero");
        assert_eq!(v["bias_position"], "prefix");
        assert_eq!(v["normalized"], false);
        assert_eq!(v["points"], 1);
        fs::remove_file(&out).ok();
    }

    #[test]
    fn resolve_rejects_normalized_and_defaults_to_both_curves() {
        let normalized = CalibrateArgs::try_parse_from([
            "calibrate",
            "--algo",
            "EDDSA",
            "--curve",
            "edwards25519",
            "--bias-class",
            "zero-prefix",
            "--min-bias",
            "6",
            "--reduction",
            "flatter",
            "--normalized",
        ])
        .unwrap();
        assert!(matches!(
            resolve(&normalized),
            Err(TuneError::InvalidValue(_))
        ));

        let both = CalibrateArgs::try_parse_from([
            "calibrate",
            "--algo",
            "EDDSA",
            "--min-bias",
            "6",
            "--reduction",
            "flatter",
            "--no-normalized",
        ])
        .unwrap();
        let plan = resolve(&both).unwrap();
        assert_eq!(plan.curves, EddsaCurve::ALL.to_vec());
        assert_eq!(plan.bias_classes, ALL_BIAS_CLASSES.to_vec());
    }
}
