use std::path::PathBuf;

use clap::Parser;
use curve_ops::Curve;
use hnp::{BiasPosition, BiasType};

use crate::cellargs::{
    normalized_invalid_for_class, offset_bias_type, parse_algo, resolve_bias_classes,
    resolve_curves, resolve_decimals, resolve_eliminate_alpha, resolve_normalized, resolve_offsets,
    resolve_reduction, validate_min_bias, Algo,
};
use crate::error::TuneError;
use crate::reduction::ReductionSpec;

pub const DEFAULT_TRIALS: u32 = 100;

/// Raw CLI arguments for `tools calibrate`. One invocation calibrates a cartesian
/// set of cells — `curves × bias-classes × orientations` — each at its smallest
/// bias `--min-bias`: it finds the smallest signature count that recovers 100% of
/// `--trials` planted bundles, then inverts the overhead-law formula to the cell's
/// `bias_loss`.
#[derive(Debug, Parser)]
pub struct CalibrateArgs {
    /// ECDSA, SCHNORR or EDDSA.
    #[arg(long)]
    pub algo: String,
    /// Curve name, e.g. SECP256K1. Omit to calibrate every supported curve.
    #[arg(long)]
    pub curve: Option<String>,
    /// Bias class `{zero,common}-{prefix,suffix}` for the end (standard-HNP)
    /// positions, or `{zero,common}-offset` for an interior (EHNP) window. Omit to
    /// calibrate all four end classes. An offset class requires `--offsets` or
    /// `--offset-steps`.
    #[arg(long)]
    pub bias_class: Option<String>,
    /// Interior bit offsets to calibrate, comma-separated (e.g. `64,96,128`).
    /// Required with an offset `--bias-class` unless `--offset-steps` generates the
    /// grid; rejected without an offset class.
    #[arg(long, value_delimiter = ',')]
    pub offsets: Vec<u32>,
    /// Auto-generate the interior offset grid (`N, 2N, …`) instead of listing
    /// `--offsets`. Mutually exclusive with `--offsets`; requires an offset class.
    #[arg(long)]
    pub offset_steps: Option<u32>,
    /// The smallest bias_size (biased bits per nonce) to anchor calibration at —
    /// the cell's recovery wall. Set it to the floor you intend to schedule in
    /// `params.json`; `bias_loss` is derived to reproduce the measured minimum
    /// recovering count at exactly this bias.
    #[arg(long)]
    pub min_bias: u32,
    /// Reduction: flatter | lll | bkz. `bias_loss` is reduction-specific, so this
    /// must match the production reduction the scheduler dispatches.
    #[arg(long)]
    pub reduction: String,
    #[arg(long)]
    pub rhf: Option<f64>,
    #[arg(long)]
    pub delta: Option<f64>,
    #[arg(long)]
    pub eta: Option<f64>,
    #[arg(long)]
    pub block_size: Option<u32>,
    #[arg(long)]
    pub max_loops: Option<u32>,
    #[arg(long)]
    pub precision: Option<u32>,
    /// Eliminate alpha. Defaults on for standard prefix/suffix cells. Offset
    /// (EHNP) cells retain α by construction: forced false, and an
    /// explicit `--eliminate-alpha true` with an offset class is rejected.
    #[arg(long, action = clap::ArgAction::Set)]
    pub eliminate_alpha: Option<bool>,
    /// Planted bundles per candidate count. The success bar defaults to 100% (each
    /// must recover); relax it with `--success-threshold`.
    #[arg(long, default_value_t = DEFAULT_TRIALS)]
    pub trials: u32,
    /// Recovery bar as a trial COUNT out of `--trials`. Omit for the production
    /// 100% bar (`success_threshold == trials`); set below `--trials` to explore how
    /// low a bias each reduction reaches at a relaxed recovery rate (e.g.
    /// `--success-threshold 90 --trials 100` for a 90% bar). Must be `1..=trials`.
    /// bias_loss calibrated below 100% is an exploration figure, NOT a production
    /// wall — the scheduler's count guarantee assumes full recovery.
    #[arg(long)]
    pub success_threshold: Option<u32>,
    /// Calibrate the **normalized** variant (the scheme's `±k` convention). Valid
    /// only for a zero prefix/suffix cell. Combine with
    /// `--no-normalized` for both. At least one orientation flag is required.
    #[arg(long)]
    pub normalized: bool,
    /// Calibrate the **raw** (as-signed) variant. At least one orientation flag is
    /// required.
    #[arg(long)]
    pub no_normalized: bool,
    /// RNG seed for reproducible synthesis.
    #[arg(long, default_value_t = 0)]
    pub seed: u64,
    /// Decimal places to round the calibrated `bias_loss` to. Rounding is a
    /// **ceiling** (round up), so the scheduler's signature count can only round up
    /// from the measured minimum — conservative, never under-schedules a cell
    ///. Bounded to 6.
    #[arg(long, default_value_t = 1)]
    pub decimals: u32,
    /// Output file for the per-cell `bias_loss` JSONL. Omit to write to stdout.
    /// The per-class conservative summary is always written to stderr.
    #[arg(long)]
    pub out: Option<PathBuf>,
}

#[derive(Debug, Clone)]
pub struct CalibratePlan {
    pub curves: Vec<Curve>,
    pub algo: Algo,
    pub bias_classes: Vec<(BiasType, BiasPosition)>,
    pub normalized: Vec<bool>,
    pub min_bias: u32,
    pub reduction: ReductionSpec,
    pub eliminate_alpha: bool,
    pub trials: u32,
    pub success_threshold: u32,
    pub seed: u64,
    pub decimals: u32,
    pub out: Option<PathBuf>,
}

pub(crate) fn resolve_success_threshold(
    success_threshold: Option<u32>,
    trials: u32,
) -> Result<u32, TuneError> {
    match success_threshold {
        None => Ok(trials),
        Some(t) if (1..=trials).contains(&t) => Ok(t),
        Some(t) => Err(TuneError::InvalidValue(format!(
            "--success-threshold must be in 1..={trials} (got {t})"
        ))),
    }
}

pub fn resolve(args: &CalibrateArgs) -> Result<CalibratePlan, TuneError> {
    let algo = parse_algo(&args.algo)?;
    let curves = resolve_curves(&args.curve)?;
    let normalized = resolve_normalized(args.normalized, args.no_normalized)?;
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

    let success_threshold = resolve_success_threshold(args.success_threshold, args.trials)?;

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

    if !normalized.contains(&false)
        && bias_classes
            .iter()
            .any(|&(t, p)| normalized_invalid_for_class(t, p))
    {
        return Err(TuneError::NormalizedRequiresZero);
    }

    Ok(CalibratePlan {
        curves,
        algo,
        bias_classes,
        normalized,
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

#[cfg(test)]
mod tests {
    use super::*;

    fn args(extra: &[&str]) -> CalibrateArgs {
        let mut argv = vec![
            "calibrate",
            "--algo",
            "ECDSA",
            "--curve",
            "SECP256K1",
            "--bias-class",
            "zero-prefix",
            "--min-bias",
            "6",
            "--reduction",
            "flatter",
            "--no-normalized",
        ];
        argv.extend_from_slice(extra);
        CalibrateArgs::try_parse_from(argv).unwrap()
    }

    #[test]
    fn trials_default_is_100_and_zero_is_rejected() {
        assert_eq!(resolve(&args(&[])).unwrap().trials, 100);
        assert_eq!(resolve(&args(&["--trials", "50"])).unwrap().trials, 50);
        assert!(matches!(
            resolve(&args(&["--trials", "0"])),
            Err(TuneError::InvalidValue(_))
        ));
    }

    #[test]
    fn success_threshold_defaults_to_trials_and_is_bounded() {
        assert_eq!(resolve(&args(&[])).unwrap().success_threshold, 100);
        assert_eq!(
            resolve(&args(&["--trials", "50"]))
                .unwrap()
                .success_threshold,
            50
        );
        let p = resolve(&args(&["--trials", "100", "--success-threshold", "90"])).unwrap();
        assert_eq!((p.trials, p.success_threshold), (100, 90));
        assert_eq!(
            resolve(&args(&["--trials", "10", "--success-threshold", "1"]))
                .unwrap()
                .success_threshold,
            1
        );
        assert!(matches!(
            resolve(&args(&["--trials", "100", "--success-threshold", "0"])),
            Err(TuneError::InvalidValue(_))
        ));
        assert!(matches!(
            resolve(&args(&["--trials", "100", "--success-threshold", "101"])),
            Err(TuneError::InvalidValue(_))
        ));
    }

    #[test]
    fn decimals_default_is_1_and_over_6_is_rejected() {
        assert_eq!(resolve(&args(&[])).unwrap().decimals, 1);
        assert_eq!(resolve(&args(&["--decimals", "3"])).unwrap().decimals, 3);
        assert_eq!(resolve(&args(&["--decimals", "0"])).unwrap().decimals, 0);
        assert!(matches!(
            resolve(&args(&["--decimals", "7"])),
            Err(TuneError::InvalidValue(_))
        ));
    }

    #[test]
    fn an_orientation_flag_is_required() {
        let argv = [
            "calibrate",
            "--algo",
            "ECDSA",
            "--curve",
            "SECP256K1",
            "--bias-class",
            "zero-prefix",
            "--min-bias",
            "6",
            "--reduction",
            "flatter",
        ];
        let parsed = CalibrateArgs::try_parse_from(argv).unwrap();
        assert!(matches!(
            resolve(&parsed),
            Err(TuneError::NormalizationRequired)
        ));
    }

    #[test]
    fn offset_class_resolves_to_ehnp_cells_with_alpha_retained() {
        let argv = [
            "calibrate",
            "--algo",
            "ECDSA",
            "--curve",
            "SECP256K1",
            "--bias-class",
            "zero-offset",
            "--offsets",
            "64,96",
            "--min-bias",
            "12",
            "--reduction",
            "bkz",
            "--block-size",
            "20",
            "--no-normalized",
        ];
        let plan = resolve(&CalibrateArgs::try_parse_from(argv).unwrap()).unwrap();
        assert_eq!(
            plan.bias_classes,
            vec![
                (BiasType::Zero, BiasPosition::Offset(64)),
                (BiasType::Zero, BiasPosition::Offset(96)),
            ]
        );
        assert!(!plan.eliminate_alpha, "offset cells retain α");
    }

    #[test]
    fn omitting_bias_class_calibrates_all_four_end_classes() {
        let argv = [
            "calibrate",
            "--algo",
            "ECDSA",
            "--curve",
            "SECP256K1",
            "--min-bias",
            "6",
            "--reduction",
            "flatter",
            "--no-normalized",
        ];
        let plan = resolve(&CalibrateArgs::try_parse_from(argv).unwrap()).unwrap();
        assert_eq!(
            plan.bias_classes,
            crate::cellargs::ALL_BIAS_CLASSES.to_vec()
        );
    }

    #[test]
    fn normalized_only_with_common_class_is_rejected() {
        let argv = [
            "calibrate",
            "--algo",
            "ECDSA",
            "--curve",
            "SECP256K1",
            "--bias-class",
            "common-prefix",
            "--min-bias",
            "6",
            "--reduction",
            "flatter",
            "--normalized",
        ];
        assert!(matches!(
            resolve(&CalibrateArgs::try_parse_from(argv).unwrap()),
            Err(TuneError::NormalizedRequiresZero)
        ));
    }
}
