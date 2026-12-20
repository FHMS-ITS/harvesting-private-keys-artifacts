pub mod cli;
pub mod eddsa;

use std::collections::BTreeMap;
use std::fs;
use std::io::{self, Write};

use curve_ops::Curve;
use hnp::{BiasPosition, BiasType};
use serde::Serialize;

use crate::cellargs::{Algo, CellConfig};
use crate::error::TuneError;
use crate::search::min_signature_count;
use crate::units::{cell_seed, enumerate_units};
use cli::{CalibrateArgs, CalibratePlan};

#[derive(Debug, Serialize, PartialEq)]
pub(crate) struct LossRecord {
    pub(crate) curve: String,
    pub(crate) algo: String,
    pub(crate) bias_type: String,
    pub(crate) bias_position: String,
    pub(crate) normalized: bool,
    pub(crate) bias_loss: f64,
    pub(crate) points: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) bias_offset: Option<u32>,
}

pub fn run(args: &CalibrateArgs) -> Result<(), TuneError> {
    if args.algo == "EDDSA" {
        return eddsa::run(args);
    }
    let plan = cli::resolve(args)?;

    let mut keys: Vec<(Curve, BiasType, BiasPosition)> = Vec::new();
    for &curve in &plan.curves {
        for &(bias_type, bias_position) in &plan.bias_classes {
            keys.push((curve, bias_type, bias_position));
        }
    }
    let group_classes: Vec<(BiasType, BiasPosition)> =
        keys.iter().map(|&(_, t, p)| (t, p)).collect();
    let units = enumerate_units(&group_classes, &plan.normalized);

    let mut records: Vec<LossRecord> = Vec::new();
    let mut failures: Vec<String> = Vec::new();

    for unit in &units {
        let (curve, bias_type, bias_position) = keys[unit.group];
        let normalized = unit.normalized;
        let nbits = curve.order().bits() as u32;
        let config = cell_config(&plan, curve, bias_type, bias_position);
        let seed = cell_seed(plan.seed, unit.group, plan.min_bias, normalized);
        let label = cell_label(
            curve,
            plan.algo,
            bias_type,
            bias_position,
            normalized,
            plan.min_bias,
        );

        match min_signature_count(&config, plan.min_bias, normalized, seed)? {
            Some(count) => match invert_loss(plan.min_bias, nbits, bias_type, count) {
                Ok(loss) => records.push(LossRecord {
                    curve: curve.canonical_name().to_string(),
                    algo: plan.algo.name().to_string(),
                    bias_type: bias_type.canonical_name().to_string(),
                    bias_position: bias_position.canonical_name().to_string(),
                    normalized,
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
    }

    write_records(&plan.out, &records)?;
    print_summary(
        plan.algo.name(),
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
            units.len()
        );
        for f in &failures {
            eprintln!("  {f}");
        }
        return Err(TuneError::CalibrationFailed {
            failed: failures.len(),
            total: units.len(),
        });
    }
    Ok(())
}

fn cell_config(
    plan: &CalibratePlan,
    curve: Curve,
    bias_type: BiasType,
    bias_position: BiasPosition,
) -> CellConfig {
    CellConfig {
        curve,
        algo: plan.algo,
        bias_type,
        bias_position,
        reduction: plan.reduction.clone(),
        eliminate_alpha: plan.eliminate_alpha,
        trials: plan.trials,
        success_threshold: plan.success_threshold,
    }
}

pub(crate) fn invert_loss(
    min_bias: u32,
    nbits: u32,
    bias_type: BiasType,
    count: u32,
) -> Result<f64, String> {
    let effective = match bias_type {
        BiasType::Zero => count as f64,
        BiasType::Common => (count - 1) as f64,
    };
    let loss = min_bias as f64 - nbits as f64 / effective;
    if !(0.0..f64::from(min_bias)).contains(&loss) {
        return Err(format!(
            "inverted bias_loss {loss:.3} outside [0, min_bias={min_bias}) at count {count} \
             (the formula at loss=0 already covers this bias; pick a smaller min_bias)"
        ));
    }
    Ok(loss)
}

pub(crate) fn ceil_to(x: f64, decimals: u32) -> f64 {
    let scale = 10f64.powi(decimals as i32);
    let scaled = x * scale;
    let nearest = scaled.round();
    let tol = scaled.abs().max(1.0) * 8.0 * f64::EPSILON;
    let n = if (scaled - nearest).abs() <= tol {
        nearest
    } else {
        scaled.ceil()
    };
    n / scale
}

#[cfg(test)]
pub(crate) fn round3(x: f64) -> f64 {
    format!("{x:.3}")
        .parse()
        .expect("a fixed-precision float string reparses")
}

pub(crate) fn offset_of(position: BiasPosition) -> Option<u32> {
    match position {
        BiasPosition::Offset(o) => Some(o),
        BiasPosition::Prefix | BiasPosition::Suffix => None,
    }
}

pub(crate) fn class_bucket(position: BiasPosition, normalized: bool) -> &'static str {
    match position {
        BiasPosition::Offset(_) => "offset",
        BiasPosition::Prefix | BiasPosition::Suffix => {
            if normalized {
                "end-normalized"
            } else {
                "end-raw"
            }
        }
    }
}

fn cell_label(
    curve: Curve,
    algo: Algo,
    bias_type: BiasType,
    bias_position: BiasPosition,
    normalized: bool,
    min_bias: u32,
) -> String {
    let orientation = if normalized { "normalized" } else { "raw" };
    let pos = match offset_of(bias_position) {
        Some(o) => format!("offset-{o}"),
        None => bias_position.canonical_name().to_string(),
    };
    format!(
        "{} {} {}-{} {} min_bias={}",
        curve.canonical_name(),
        algo.name(),
        bias_type.canonical_name(),
        pos,
        orientation,
        min_bias
    )
}

pub(crate) fn write_records(
    out: &Option<std::path::PathBuf>,
    records: &[LossRecord],
) -> Result<(), TuneError> {
    let mut text = String::new();
    for r in records {
        text.push_str(&serde_json::to_string(r)?);
        text.push('\n');
    }
    match out {
        Some(path) => fs::write(path, &text)?,
        None => io::stdout().lock().write_all(text.as_bytes())?,
    }
    Ok(())
}

pub(crate) fn print_summary(
    algo: &str,
    reduction: &str,
    trials: u32,
    success_threshold: u32,
    min_bias: u32,
    records: &[LossRecord],
) {
    let maxes = class_maxes(records);
    eprintln!(
        "calibrated {} cell(s) (algo {}, reduction {}, {}/{} recovered, min_bias {})",
        records.len(),
        algo,
        reduction,
        success_threshold,
        trials,
        min_bias,
    );
    eprintln!("per-class conservative bias_loss (max over cells) — for params.json:");
    for ((curve, bucket), loss) in &maxes {
        eprintln!("  {curve:<12} {bucket:<14} {loss}");
    }
}

pub(crate) fn class_maxes(records: &[LossRecord]) -> BTreeMap<(String, &'static str), f64> {
    let mut maxes: BTreeMap<(String, &'static str), f64> = BTreeMap::new();
    for r in records {
        let position = position_from_record(r);
        let key = (r.curve.clone(), class_bucket(position, r.normalized));
        maxes
            .entry(key)
            .and_modify(|m| {
                if r.bias_loss > *m {
                    *m = r.bias_loss;
                }
            })
            .or_insert(r.bias_loss);
    }
    maxes
}

fn position_from_record(r: &LossRecord) -> BiasPosition {
    match r.bias_offset {
        Some(o) => BiasPosition::Offset(o),
        None => BiasPosition::Prefix,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::Parser;
    use std::path::PathBuf;
    use std::time::{SystemTime, UNIX_EPOCH};

    #[test]
    fn invert_loss_goldens_zero_and_common() {
        let zero = round3(invert_loss(44, 256, BiasType::Zero, 6).unwrap());
        assert_eq!(zero, 1.333);
        let common = round3(invert_loss(6, 256, BiasType::Common, 55).unwrap());
        assert_eq!(common, 1.259);
        assert_eq!(
            round3(invert_loss(6, 256, BiasType::Zero, 64).unwrap()),
            2.0
        );
    }

    #[test]
    fn invert_loss_rejects_out_of_range() {
        assert!(invert_loss(6, 256, BiasType::Common, 43).is_err());
    }

    #[test]
    fn round3_is_half_to_even() {
        assert_eq!(round3(0.0625), 0.062);
        assert_eq!(round3(1.2346), 1.235);
        assert_eq!(round3(72.0), 72.0);
    }

    #[test]
    fn ceil_to_rounds_up_never_down() {
        assert_eq!(ceil_to(1.077, 1), 1.1);
        assert_eq!(ceil_to(1.937, 1), 2.0);
        assert_eq!(ceil_to(0.88, 1), 0.9);
        assert_eq!(ceil_to(0.776, 1), 0.8);
        assert_eq!(ceil_to(1.9, 1), 1.9);
        assert_eq!(ceil_to(2.0, 1), 2.0);
        assert_eq!(ceil_to(72.0, 1), 72.0);
        assert_eq!(ceil_to(1.2341, 3), 1.235);
        assert_eq!(ceil_to(1.9, 0), 2.0);
        assert_eq!(ceil_to(2.0, 0), 2.0);
    }

    #[test]
    fn ceil_to_grid_snap_holds_at_max_decimals() {
        for v in [9.999999_f64, 5.123456, 2.000001, 7.654321] {
            let r = ceil_to(v, 6);
            assert!(
                (r - v).abs() < 1e-7,
                "decimals=6 on-grid value {v} bumped to {r}"
            );
        }
    }

    #[test]
    fn class_bucket_keys_off_position_and_orientation() {
        assert_eq!(class_bucket(BiasPosition::Prefix, false), "end-raw");
        assert_eq!(class_bucket(BiasPosition::Suffix, true), "end-normalized");
        assert_eq!(class_bucket(BiasPosition::Offset(64), false), "offset");
        assert_eq!(class_bucket(BiasPosition::Prefix, false), "end-raw");
    }

    fn rec(curve: &str, pos: &str, normalized: bool, offset: Option<u32>, loss: f64) -> LossRecord {
        LossRecord {
            curve: curve.into(),
            algo: "ECDSA".into(),
            bias_type: "zero".into(),
            bias_position: pos.into(),
            normalized,
            bias_loss: loss,
            points: 1,
            bias_offset: offset,
        }
    }

    #[test]
    fn class_maxes_takes_the_max_per_bucket() {
        let records = vec![
            rec("SECP256K1", "suffix", false, None, 2.1),
            rec("SECP256K1", "prefix", false, None, 1.5),
            rec("SECP256K1", "prefix", true, None, 1.8),
            rec("SECP256K1", "offset", false, Some(64), 3.4),
        ];
        let maxes = class_maxes(&records);
        assert_eq!(maxes[&("SECP256K1".to_string(), "end-raw")], 2.1);
        assert_eq!(maxes[&("SECP256K1".to_string(), "end-normalized")], 1.8);
        assert_eq!(maxes[&("SECP256K1".to_string(), "offset")], 3.4);
    }

    #[test]
    fn cell_config_threads_the_success_threshold() {
        let plan = CalibratePlan {
            curves: vec![Curve::Secp256k1],
            algo: Algo::Ecdsa,
            bias_classes: vec![(BiasType::Zero, BiasPosition::Prefix)],
            normalized: vec![false],
            min_bias: 6,
            reduction: crate::reduction::ReductionSpec::Flatter { rhf: None },
            eliminate_alpha: true,
            trials: 7,
            success_threshold: 5,
            seed: 0,
            decimals: 1,
            out: None,
        };
        let c = cell_config(
            &plan,
            Curve::Secp256k1,
            BiasType::Zero,
            BiasPosition::Prefix,
        );
        assert_eq!(c.trials, 7);
        assert_eq!(
            c.success_threshold, 5,
            "cell_config must copy plan.success_threshold, not hardwire trials"
        );
    }

    #[test]
    fn record_serialises_to_fit_losses_shape() {
        let r = rec("SECP256K1", "prefix", false, None, 1.333);
        let v = serde_json::to_value(&r).unwrap();
        assert_eq!(v["curve"], "SECP256K1");
        assert_eq!(v["bias_position"], "prefix");
        assert_eq!(v["bias_loss"], 1.333);
        assert_eq!(v["points"], 1);
        assert!(v.get("bias_offset").is_none());
        let o = rec("SECP256K1", "offset", false, Some(64), 3.4);
        assert_eq!(serde_json::to_value(&o).unwrap()["bias_offset"], 64);
    }

    fn temp_out(tag: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        std::env::temp_dir().join(format!("calibrate_{tag}_{nanos}.jsonl"))
    }

    #[test]
    fn run_emits_a_calibrated_record_for_a_large_leak() {
        let out = temp_out("run");
        let args = CalibrateArgs::try_parse_from([
            "calibrate",
            "--algo",
            "ECDSA",
            "--curve",
            "SECP256K1",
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
        assert_eq!(v["curve"], "SECP256K1");
        assert_eq!(v["bias_type"], "zero");
        assert_eq!(v["bias_position"], "prefix");
        assert_eq!(v["normalized"], false);
        assert_eq!(v["points"], 1);
        assert_eq!(v["bias_loss"], 72.0);

        fs::remove_file(&out).ok();
    }

    #[test]
    fn run_fails_loud_when_a_cell_cannot_be_calibrated() {
        let out = temp_out("fail");
        let args = CalibrateArgs::try_parse_from([
            "calibrate",
            "--algo",
            "ECDSA",
            "--curve",
            "SECP256K1",
            "--bias-class",
            "zero-prefix",
            "--min-bias",
            "1",
            "--reduction",
            "flatter",
            "--no-normalized",
            "--trials",
            "1",
            "--out",
            out.to_str().unwrap(),
        ])
        .unwrap();

        let err = run(&args).unwrap_err();
        assert!(
            matches!(
                err,
                TuneError::CalibrationFailed {
                    failed: 1,
                    total: 1
                }
            ),
            "an unrecoverable min_bias fails the cell, got {err:?}"
        );
        assert_eq!(fs::read_to_string(&out).unwrap().trim(), "");

        fs::remove_file(&out).ok();
    }
}
