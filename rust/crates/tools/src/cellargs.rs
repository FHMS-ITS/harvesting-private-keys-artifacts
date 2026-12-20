use curve_ops::Curve;
use hnp::{BiasPosition, BiasType};

use crate::error::TuneError;
use crate::reduction::ReductionSpec;

pub const ALL_BIAS_CLASSES: [(BiasType, BiasPosition); 4] = [
    (BiasType::Zero, BiasPosition::Prefix),
    (BiasType::Zero, BiasPosition::Suffix),
    (BiasType::Common, BiasPosition::Prefix),
    (BiasType::Common, BiasPosition::Suffix),
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Algo {
    Ecdsa,
    Schnorr,
}

impl Algo {
    pub fn name(self) -> &'static str {
        match self {
            Algo::Ecdsa => "ECDSA",
            Algo::Schnorr => "SCHNORR",
        }
    }
}

#[derive(Debug, Clone)]
pub struct CellConfig {
    pub curve: Curve,
    pub algo: Algo,
    pub bias_type: BiasType,
    pub bias_position: BiasPosition,
    pub reduction: ReductionSpec,
    pub eliminate_alpha: bool,
    pub trials: u32,
    pub success_threshold: u32,
}

pub(crate) fn resolve_curves(flag: &Option<String>) -> Result<Vec<Curve>, TuneError> {
    match flag {
        Some(name) => {
            let c = Curve::from_canonical_name(name)
                .ok_or_else(|| TuneError::UnknownCurve(name.clone()))?;
            Ok(vec![c])
        }
        None => Ok(Curve::ALL.to_vec()),
    }
}

pub(crate) fn resolve_normalized(
    normalized: bool,
    no_normalized: bool,
) -> Result<Vec<bool>, TuneError> {
    let mut set = Vec::with_capacity(2);
    if no_normalized {
        set.push(false);
    }
    if normalized {
        set.push(true);
    }
    if set.is_empty() {
        return Err(TuneError::NormalizationRequired);
    }
    Ok(set)
}

pub(crate) fn normalized_invalid_for_class(
    bias_type: BiasType,
    bias_position: BiasPosition,
) -> bool {
    bias_type == BiasType::Common || matches!(bias_position, BiasPosition::Offset(_))
}

pub(crate) fn resolve_jobs(jobs: Option<usize>) -> Result<usize, TuneError> {
    match jobs {
        Some(0) => Err(TuneError::InvalidValue("--jobs must be >= 1".to_string())),
        Some(n) => Ok(n),
        None => Ok(std::thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(1)),
    }
}

pub(crate) fn parse_algo(name: &str) -> Result<Algo, TuneError> {
    match name {
        "ECDSA" => Ok(Algo::Ecdsa),
        "SCHNORR" => Ok(Algo::Schnorr),
        _ => Err(TuneError::UnknownAlgo(name.to_string())),
    }
}

pub(crate) fn parse_bias_class(s: &str) -> Result<(BiasType, BiasPosition), TuneError> {
    let invalid = || TuneError::InvalidBiasClass(s.to_string());
    let (t, p) = s.split_once('-').ok_or_else(invalid)?;
    let bias_type = BiasType::from_canonical_name(t).ok_or_else(invalid)?;
    let position = BiasPosition::from_canonical_name(p).ok_or_else(invalid)?;
    Ok((bias_type, position))
}

pub(crate) fn offset_bias_type(s: &str) -> Option<BiasType> {
    match s {
        "zero-offset" => Some(BiasType::Zero),
        "common-offset" => Some(BiasType::Common),
        _ => None,
    }
}

pub(crate) fn resolve_offsets(
    offset_steps: Option<u32>,
    offsets: &[u32],
    offset_class: Option<BiasType>,
    min_bias: u32,
    curves: &[Curve],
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
    Ok(offset_grid(step, min_bias, curves))
}

fn offset_grid(step: u32, min_bias: u32, curves: &[Curve]) -> Vec<u32> {
    let max_offset = curves
        .iter()
        .map(|c| {
            (c.order().bits() as u32)
                .saturating_sub(min_bias)
                .saturating_sub(1)
        })
        .min()
        .unwrap_or(0);
    (1..)
        .map(|k| k * step)
        .take_while(|&o| o <= max_offset)
        .collect()
}

pub(crate) fn resolve_bias_classes(
    bias_class: &Option<String>,
    offset_class: Option<BiasType>,
    offsets: &[u32],
    curves: &[Curve],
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

fn validate_offset(o: u32, min_bias: u32, curves: &[Curve]) -> Result<(), TuneError> {
    if o < 1 {
        return Err(TuneError::InvalidOffset(format!(
            "offset {o} must be >= 1 (offset 0 is a suffix bias)"
        )));
    }
    for &c in curves {
        let nbits = c.order().bits() as u32;
        if o + min_bias >= nbits {
            return Err(TuneError::InvalidOffset(format!(
                "offset {o} + --min-bias {min_bias} must be < {nbits} (nbits of {})",
                c.canonical_name()
            )));
        }
    }
    Ok(())
}

pub(crate) fn resolve_eliminate_alpha(
    flag: Option<bool>,
    is_offset: bool,
) -> Result<bool, TuneError> {
    if is_offset {
        match flag {
            Some(true) => Err(TuneError::OffsetEliminateAlphaUnsupported),
            _ => Ok(false),
        }
    } else {
        Ok(flag.unwrap_or(true))
    }
}

pub(crate) fn validate_min_bias(min_bias: u32, curves: &[Curve]) -> Result<(), TuneError> {
    if min_bias < 1 {
        return Err(TuneError::InvalidValue(
            "--min-bias must be >= 1".to_string(),
        ));
    }
    for &c in curves {
        let nbits = c.order().bits() as u32;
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

pub(crate) fn resolve_decimals(decimals: u32) -> Result<u32, TuneError> {
    if decimals > 6 {
        return Err(TuneError::InvalidValue(format!(
            "--decimals {decimals} must be <= 6"
        )));
    }
    Ok(decimals)
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn resolve_reduction(
    reduction: &str,
    rhf: Option<f64>,
    delta: Option<f64>,
    eta: Option<f64>,
    block_size: Option<u32>,
    max_loops: Option<u32>,
    precision: Option<u32>,
) -> Result<ReductionSpec, TuneError> {
    let reject = |present: bool, flag: &str| -> Result<(), TuneError> {
        if present {
            Err(TuneError::MismatchedReductionFlag {
                reduction: reduction.to_string(),
                flag: flag.to_string(),
            })
        } else {
            Ok(())
        }
    };
    match reduction {
        "flatter" => {
            reject(delta.is_some(), "delta")?;
            reject(eta.is_some(), "eta")?;
            reject(block_size.is_some(), "block-size")?;
            reject(max_loops.is_some(), "max-loops")?;
            reject(precision.is_some(), "precision")?;
            Ok(ReductionSpec::Flatter { rhf })
        }
        "lll" => {
            reject(rhf.is_some(), "rhf")?;
            reject(block_size.is_some(), "block-size")?;
            reject(max_loops.is_some(), "max-loops")?;
            reject(precision.is_some(), "precision")?;
            Ok(ReductionSpec::Lll { delta, eta })
        }
        "bkz" => {
            reject(rhf.is_some(), "rhf")?;
            reject(delta.is_some(), "delta")?;
            reject(eta.is_some(), "eta")?;
            let block_size = block_size.ok_or_else(|| TuneError::MissingReductionFlag {
                reduction: reduction.to_string(),
                flag: "block-size".to_string(),
            })?;
            Ok(ReductionSpec::Bkz {
                block_size,
                max_loops,
                precision,
            })
        }
        other => Err(TuneError::UnknownReduction(other.to_string())),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_all_bias_classes() {
        assert_eq!(
            parse_bias_class("zero-prefix").unwrap(),
            (BiasType::Zero, BiasPosition::Prefix)
        );
        assert_eq!(
            parse_bias_class("common-suffix").unwrap(),
            (BiasType::Common, BiasPosition::Suffix)
        );
        assert!(matches!(
            parse_bias_class("zero-offset"),
            Err(TuneError::InvalidBiasClass(_))
        ));
        assert_eq!(offset_bias_type("zero-offset"), Some(BiasType::Zero));
        assert_eq!(offset_bias_type("common-offset"), Some(BiasType::Common));
        assert_eq!(offset_bias_type("zero-prefix"), None);
    }

    #[test]
    fn resolve_curves_explicit_or_all_and_unknown_rejected() {
        assert_eq!(
            resolve_curves(&Some("SECP256R1".to_string())).unwrap(),
            vec![Curve::Secp256r1]
        );
        assert_eq!(resolve_curves(&None).unwrap(), Curve::ALL.to_vec());
        assert!(matches!(
            resolve_curves(&Some("secp256k1".to_string())),
            Err(TuneError::UnknownCurve(s)) if s == "secp256k1"
        ));
    }

    #[test]
    fn parse_algo_accepts_only_canonical_names() {
        assert_eq!(parse_algo("ECDSA").unwrap(), Algo::Ecdsa);
        assert_eq!(parse_algo("SCHNORR").unwrap(), Algo::Schnorr);
        assert!(matches!(
            parse_algo("ecdsa"),
            Err(TuneError::UnknownAlgo(_))
        ));
    }

    #[test]
    fn normalized_flags_build_the_requested_set_and_neither_is_rejected() {
        assert_eq!(resolve_normalized(false, true).unwrap(), vec![false]);
        assert_eq!(resolve_normalized(true, false).unwrap(), vec![true]);
        assert_eq!(resolve_normalized(true, true).unwrap(), vec![false, true]);
        assert!(matches!(
            resolve_normalized(false, false),
            Err(TuneError::NormalizationRequired)
        ));
    }

    #[test]
    fn normalized_invalid_only_for_common_or_offset() {
        assert!(!normalized_invalid_for_class(
            BiasType::Zero,
            BiasPosition::Prefix
        ));
        assert!(normalized_invalid_for_class(
            BiasType::Common,
            BiasPosition::Prefix
        ));
        assert!(normalized_invalid_for_class(
            BiasType::Zero,
            BiasPosition::Offset(64)
        ));
    }

    #[test]
    fn min_bias_must_be_in_range_for_every_curve() {
        assert!(matches!(
            validate_min_bias(256, &[Curve::Secp256k1]),
            Err(TuneError::InvalidValue(_))
        ));
        assert!(matches!(
            validate_min_bias(300, &Curve::ALL),
            Err(TuneError::InvalidValue(_))
        ));
        assert!(matches!(
            validate_min_bias(0, &[Curve::Secp256k1]),
            Err(TuneError::InvalidValue(_))
        ));
        assert!(validate_min_bias(6, &[Curve::Secp256k1]).is_ok());
    }

    #[test]
    fn offset_steps_generates_grid_up_to_the_geometry_bound() {
        let offs =
            resolve_offsets(Some(8), &[], Some(BiasType::Zero), 16, &[Curve::Secp256k1]).unwrap();
        assert_eq!(offs.first(), Some(&8));
        assert_eq!(offs.last(), Some(&232));
        assert_eq!(offs.len(), 29);
        assert!(offs.iter().all(|&o| o % 8 == 0 && o + 16 < 256));
    }

    #[test]
    fn offset_steps_rejects_offsets_combo_and_non_offset_class() {
        assert!(matches!(
            resolve_offsets(
                Some(8),
                &[64],
                Some(BiasType::Zero),
                16,
                &[Curve::Secp256k1]
            ),
            Err(TuneError::InvalidValue(_))
        ));
        assert!(matches!(
            resolve_offsets(Some(8), &[], None, 16, &[Curve::Secp256k1]),
            Err(TuneError::InvalidValue(_))
        ));
    }

    #[test]
    fn bias_classes_expand_offset_grid_omitted_all_four_and_reject_stray_offsets() {
        assert_eq!(
            resolve_bias_classes(
                &Some("zero-offset".to_string()),
                Some(BiasType::Zero),
                &[64, 96],
                &[Curve::Secp256k1],
                120,
            )
            .unwrap(),
            vec![
                (BiasType::Zero, BiasPosition::Offset(64)),
                (BiasType::Zero, BiasPosition::Offset(96)),
            ]
        );
        assert!(matches!(
            resolve_bias_classes(
                &Some("zero-offset".to_string()),
                Some(BiasType::Zero),
                &[],
                &[Curve::Secp256k1],
                120,
            ),
            Err(TuneError::OffsetsRequired)
        ));
        assert_eq!(
            resolve_bias_classes(&None, None, &[], &[Curve::Secp256k1], 200).unwrap(),
            ALL_BIAS_CLASSES.to_vec()
        );
        assert!(matches!(
            resolve_bias_classes(&None, None, &[64], &[Curve::Secp256k1], 200),
            Err(TuneError::OffsetsNotAllowed)
        ));
        assert!(matches!(
            resolve_bias_classes(
                &Some("zero-offset".to_string()),
                Some(BiasType::Zero),
                &[200],
                &[Curve::Secp256k1],
                120,
            ),
            Err(TuneError::InvalidOffset(_))
        ));
    }

    #[test]
    fn eliminate_alpha_defaults_on_for_end_and_forced_off_for_offset() {
        assert!(resolve_eliminate_alpha(None, false).unwrap());
        assert!(!resolve_eliminate_alpha(Some(false), false).unwrap());
        assert!(!resolve_eliminate_alpha(None, true).unwrap());
        assert!(matches!(
            resolve_eliminate_alpha(Some(true), true),
            Err(TuneError::OffsetEliminateAlphaUnsupported)
        ));
    }

    #[test]
    fn jobs_defaults_to_available_parallelism_and_rejects_zero() {
        let want = std::thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(1);
        assert_eq!(resolve_jobs(None).unwrap(), want);
        assert_eq!(resolve_jobs(Some(4)).unwrap(), 4);
        assert!(matches!(
            resolve_jobs(Some(0)),
            Err(TuneError::InvalidValue(_))
        ));
    }

    #[test]
    fn flatter_rhf_is_optional_and_pinned_and_mismatches_rejected() {
        assert_eq!(
            resolve_reduction("flatter", None, None, None, None, None, None).unwrap(),
            ReductionSpec::Flatter { rhf: None }
        );
        assert_eq!(
            resolve_reduction("flatter", Some(1.025), None, None, None, None, None).unwrap(),
            ReductionSpec::Flatter { rhf: Some(1.025) }
        );
        assert!(matches!(
            resolve_reduction("lll", Some(1.03), None, None, None, None, None),
            Err(TuneError::MismatchedReductionFlag { .. })
        ));
        assert!(matches!(
            resolve_reduction("bkz", None, None, None, None, None, None),
            Err(TuneError::MissingReductionFlag { .. })
        ));
        assert_eq!(
            resolve_reduction("bkz", None, None, None, Some(20), None, None).unwrap(),
            ReductionSpec::Bkz {
                block_size: 20,
                max_loops: None,
                precision: None
            }
        );
    }
}
