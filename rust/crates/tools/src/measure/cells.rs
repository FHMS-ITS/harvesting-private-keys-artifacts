use std::collections::HashMap;

use curve_ops::eddsa::EddsaCurve;
use curve_ops::Curve;
use hnp::{BiasPosition, BiasType, NonceBias};
use serde::Deserialize;
use serde_json::Value;

use super::error::MeasureError;

#[derive(Clone, Debug, PartialEq)]
pub struct MeasureCell {
    pub bias_type: BiasType,
    pub bias_position: BiasPosition,
    pub bias_size: u32,
    pub signature_count: u32,
    pub normalized: bool,
    pub eliminate_alpha: bool,
    pub centering: bool,
    pub reconcile_orientation: bool,
}

impl MeasureCell {
    pub fn canonical(&self) -> String {
        let bt = match self.bias_type {
            BiasType::Zero => "zero",
            BiasType::Common => "common",
        };
        let (pos, off) = match self.bias_position {
            BiasPosition::Prefix => ("prefix".to_string(), "-".to_string()),
            BiasPosition::Suffix => ("suffix".to_string(), "-".to_string()),
            BiasPosition::Offset(o) => ("offset".to_string(), o.to_string()),
        };
        format!(
            "{bt}|{pos}|{off}|{}|{}|{}|{}|{}|{}",
            self.bias_size,
            self.signature_count,
            self.normalized,
            self.eliminate_alpha,
            self.centering,
            self.reconcile_orientation,
        )
    }

    pub fn nonce_bias(&self) -> NonceBias {
        NonceBias {
            size: self.bias_size,
            position: self.bias_position,
            bias_type: self.bias_type,
        }
    }
}

pub fn count_floor(bias_type: BiasType) -> u32 {
    match bias_type {
        BiasType::Zero => 2,
        BiasType::Common => 3,
    }
}

pub fn count_for_bias(bias_loss: f64, nbits: u32, bias_type: BiasType, bias_size: u32) -> u32 {
    let base = (nbits as f64 / (bias_size as f64 - bias_loss)).ceil() as u32;
    let base = if bias_type == BiasType::Common {
        base + 1
    } else {
        base
    };
    base.max(count_floor(bias_type))
}

pub fn cap_count(bias_loss: f64, nbits: u32, bias_type: BiasType, min_bias: u32) -> u32 {
    count_for_bias(bias_loss, nbits, bias_type, min_bias)
}

fn bias_size_upper(nbits: u32, min_bias: u32, position: BiasPosition) -> u32 {
    let geometry_cap = match position {
        BiasPosition::Offset(o) => nbits.saturating_sub(o).saturating_sub(1),
        _ => nbits.saturating_sub(2),
    };
    geometry_cap.max(min_bias)
}

fn centering_for(bias_type: BiasType, position: BiasPosition, row_normalized: bool) -> bool {
    bias_type == BiasType::Zero
        && matches!(position, BiasPosition::Prefix | BiasPosition::Suffix)
        && !row_normalized
}

fn reconcile_orientation_for(
    bias_type: BiasType,
    position: BiasPosition,
    source_normalized: bool,
) -> bool {
    bias_type == BiasType::Common
        && matches!(position, BiasPosition::Prefix | BiasPosition::Suffix)
        && source_normalized
}

#[derive(Clone, Copy, Debug)]
pub struct ClassLoss {
    pub bias_loss: f64,
    pub min_bias: u32,
}

#[derive(Clone, Debug)]
pub struct ResolvedCurve {
    pub nbits: u32,
    pub reduction: String,
    pub reduction_params: Value,
    pub zero_prefix: Option<ClassLoss>,
    pub zero_suffix: Option<ClassLoss>,
    pub common_prefix: Option<ClassLoss>,
    pub common_suffix: Option<ClassLoss>,
    pub zero_prefix_norm: Option<ClassLoss>,
    pub zero_suffix_norm: Option<ClassLoss>,
    pub offset_step: u32,
    pub offset_zero: Option<ClassLoss>,
    pub offset_common: Option<ClassLoss>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawConfig {
    curves: HashMap<String, CurveSpec>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CurveSpec {
    reduction: String,
    reduction_params: Value,
    #[serde(default)]
    algos: HashMap<String, AlgoSpec>,
}

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct AlgoSpec {
    #[serde(default)]
    end: HashMap<String, ClassSpec>,
    offset: Option<OffsetSpec>,
}

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct ClassSpec {
    bias_loss: Option<f64>,
    min_bias: Option<u32>,
}

impl ClassSpec {
    fn resolve(&self, label: &str) -> Result<ClassLoss, MeasureError> {
        match (self.bias_loss, self.min_bias) {
            (Some(bias_loss), Some(min_bias)) => Ok(ClassLoss {
                bias_loss,
                min_bias,
            }),
            _ => Err(MeasureError::Config(format!(
                "{label}: bias_loss and min_bias are both required"
            ))),
        }
    }
}

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct OffsetSpec {
    step: Option<u32>,
    zero: Option<ClassSpec>,
    common: Option<ClassSpec>,
}

const END_CLASS_KEYS: [(&str, BiasType, BiasPosition, bool); 6] = [
    ("zero_prefix", BiasType::Zero, BiasPosition::Prefix, false),
    ("zero_suffix", BiasType::Zero, BiasPosition::Suffix, false),
    (
        "common_prefix",
        BiasType::Common,
        BiasPosition::Prefix,
        false,
    ),
    (
        "common_suffix",
        BiasType::Common,
        BiasPosition::Suffix,
        false,
    ),
    (
        "zero_prefix_normalized",
        BiasType::Zero,
        BiasPosition::Prefix,
        true,
    ),
    (
        "zero_suffix_normalized",
        BiasType::Zero,
        BiasPosition::Suffix,
        true,
    ),
];

const MIN_BIAS_FLOOR: u32 = 4;

fn curve_meta(name: &str) -> Option<(u32, CurveFamily)> {
    if let Some(c) = Curve::from_canonical_name(name) {
        return Some((c.order().bits() as u32, CurveFamily::Weierstrass));
    }
    let ec = match name {
        "EDWARDS25519" => EddsaCurve::Ed25519,
        "EDWARDS448" => EddsaCurve::Ed448,
        _ => return None,
    };
    Some((ec.order().bits() as u32, CurveFamily::Edwards))
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum CurveFamily {
    Weierstrass,
    Edwards,
}

pub struct Config {
    curves: HashMap<String, CurveSpec>,
}

impl Config {
    pub fn load_bytes(b: &[u8]) -> Result<Config, MeasureError> {
        let raw: RawConfig = serde_json::from_slice(b)
            .map_err(|e| MeasureError::Config(format!("parse attack-params config: {e}")))?;
        let cfg = Config { curves: raw.curves };
        cfg.validate()?;
        Ok(cfg)
    }

    fn validate(&self) -> Result<(), MeasureError> {
        for (cname, cs) in &self.curves {
            let (nbits, family) = curve_meta(cname)
                .ok_or_else(|| MeasureError::Config(format!("curves: unknown curve {cname:?}")))?;
            validate_reduction(&cs.reduction, &cs.reduction_params)
                .map_err(|e| MeasureError::Config(format!("curve {cname}: {e}")))?;
            for (aname, as_) in &cs.algos {
                validate_pairing(cname, family, aname)?;
                for (key_name, cspec) in &as_.end {
                    let &(_, _, bias_pos, normalized) = END_CLASS_KEYS
                        .iter()
                        .find(|(k, ..)| k == key_name)
                        .ok_or_else(|| {
                            MeasureError::Config(format!(
                                "curve {cname} algo {aname}: unknown end class {key_name:?}"
                            ))
                        })?;
                    if family == CurveFamily::Edwards && normalized {
                        return Err(MeasureError::Config(format!(
                            "curve {cname} algo {aname}: EdDSA is raw-only; normalized class \
                             {key_name:?} is not allowed"
                        )));
                    }
                    let bias_type = end_bias_type(bias_pos, key_name);
                    let label = format!("curve {cname} algo {aname} {key_name}");
                    let loss = cspec.resolve(&label)?;
                    check_class(&label, loss, bias_type, nbits)?;
                }
                validate_offset(cname, aname, as_.offset.as_ref(), nbits)?;
            }
        }
        Ok(())
    }

    pub fn resolve(&self, curve: Curve, algo: &str) -> ResolvedCurve {
        self.resolve_named(curve.canonical_name(), curve.order().bits() as u32, algo)
    }

    pub fn resolve_eddsa(&self, curve: EddsaCurve, algo: &str) -> ResolvedCurve {
        let name = match curve {
            EddsaCurve::Ed25519 => "EDWARDS25519",
            EddsaCurve::Ed448 => "EDWARDS448",
        };
        self.resolve_named(name, curve.order().bits() as u32, algo)
    }

    fn resolve_named(&self, name: &str, nbits: u32, algo: &str) -> ResolvedCurve {
        let mut rc = ResolvedCurve {
            nbits,
            reduction: String::new(),
            reduction_params: Value::Null,
            zero_prefix: None,
            zero_suffix: None,
            common_prefix: None,
            common_suffix: None,
            zero_prefix_norm: None,
            zero_suffix_norm: None,
            offset_step: 0,
            offset_zero: None,
            offset_common: None,
        };
        let Some(cs) = self.curves.get(name) else {
            return rc;
        };
        rc.reduction = cs.reduction.clone();
        rc.reduction_params = cs.reduction_params.clone();
        let Some(as_) = cs.algos.get(algo) else {
            return rc;
        };
        let present = |key: &str| -> Option<ClassLoss> {
            as_.end.get(key).map(|s| {
                s.resolve(key)
                    .expect("validated config has complete present cells")
            })
        };
        rc.zero_prefix = present("zero_prefix");
        rc.zero_suffix = present("zero_suffix");
        rc.common_prefix = present("common_prefix");
        rc.common_suffix = present("common_suffix");
        rc.zero_prefix_norm = present("zero_prefix_normalized");
        rc.zero_suffix_norm = present("zero_suffix_normalized");
        if let Some(off) = &as_.offset {
            rc.offset_step = off.step.expect("validated offset has a step");
            rc.offset_zero = off
                .zero
                .as_ref()
                .map(|s| s.resolve("offset.zero").expect("validated offset.zero"));
            rc.offset_common = off
                .common
                .as_ref()
                .map(|s| s.resolve("offset.common").expect("validated offset.common"));
        }
        rc
    }
}

fn end_bias_type(_position: BiasPosition, key_name: &str) -> BiasType {
    if key_name.starts_with("common") {
        BiasType::Common
    } else {
        BiasType::Zero
    }
}

fn validate_pairing(cname: &str, family: CurveFamily, aname: &str) -> Result<(), MeasureError> {
    match family {
        CurveFamily::Edwards => {
            if aname != "EDDSA" {
                return Err(MeasureError::Config(format!(
                    "curve {cname} (Edwards) supports only EDDSA, not {aname}"
                )));
            }
        }
        CurveFamily::Weierstrass => {
            if aname == "EDDSA" {
                return Err(MeasureError::Config(format!(
                    "curve {cname} (Weierstrass) supports only ECDSA/SCHNORR, not EDDSA"
                )));
            }
            if aname != "ECDSA" && aname != "SCHNORR" {
                return Err(MeasureError::Config(format!(
                    "curve {cname}: unknown algo {aname:?}"
                )));
            }
        }
    }
    Ok(())
}

fn validate_offset(
    cname: &str,
    aname: &str,
    off: Option<&OffsetSpec>,
    nbits: u32,
) -> Result<(), MeasureError> {
    let Some(off) = off else {
        return Ok(());
    };
    match off.step {
        Some(step) if step > 0 => {}
        _ => {
            return Err(MeasureError::Config(format!(
                "curve {cname} algo {aname} offset: step must be > 0"
            )))
        }
    }
    for (label, spec, bias_type) in [
        ("offset.zero", off.zero.as_ref(), BiasType::Zero),
        ("offset.common", off.common.as_ref(), BiasType::Common),
    ] {
        let Some(spec) = spec else {
            continue;
        };
        let full = format!("curve {cname} algo {aname} {label}");
        let loss = spec.resolve(&full)?;
        check_class(&full, loss, bias_type, nbits)?;
    }
    Ok(())
}

fn check_class(
    label: &str,
    loss: ClassLoss,
    bias_type: BiasType,
    nbits: u32,
) -> Result<(), MeasureError> {
    if loss.min_bias < MIN_BIAS_FLOOR {
        return Err(MeasureError::Config(format!(
            "{label}: min_bias {} below the {MIN_BIAS_FLOOR}-bit recovery floor",
            loss.min_bias
        )));
    }
    if loss.bias_loss < 0.0 || loss.bias_loss >= loss.min_bias as f64 {
        return Err(MeasureError::Config(format!(
            "{label}: bias_loss {} must satisfy 0 <= bias_loss < min_bias {} (pole)",
            loss.bias_loss, loss.min_bias
        )));
    }
    let cap = cap_count(loss.bias_loss, nbits, bias_type, loss.min_bias);
    if cap > nbits {
        return Err(MeasureError::Config(format!(
            "{label}: min_bias {} breakover {cap} exceeds nbits {nbits}",
            loss.min_bias
        )));
    }
    Ok(())
}

fn validate_reduction(reduction: &str, params: &Value) -> Result<(), MeasureError> {
    if !matches!(reduction, "flatter" | "lll" | "bkz") {
        return Err(MeasureError::Config(format!(
            "unknown reduction {reduction:?}"
        )));
    }
    if !params.is_object() {
        return Err(MeasureError::Config(
            "reduction_params is not a JSON object".into(),
        ));
    }
    if reduction == "bkz" {
        let bs = params.get("block_size").and_then(Value::as_u64);
        match bs {
            Some(n) if n > 0 => {}
            _ => {
                return Err(MeasureError::Config(
                    "bkz reduction_params requires a positive block_size".into(),
                ))
            }
        }
    }
    Ok(())
}

pub fn feasible(
    rc: &ResolvedCurve,
    source_normalized: bool,
    watermark: u32,
    current_count: u32,
) -> Vec<MeasureCell> {
    let mut out = Vec::new();
    let add = |bias_type: BiasType,
               position: BiasPosition,
               normalized: bool,
               bias_loss: f64,
               min_bias: u32,
               eliminate_alpha: bool,
               out: &mut Vec<MeasureCell>| {
        let upper = bias_size_upper(rc.nbits, min_bias, position);
        let mut seen: std::collections::HashSet<u32> = std::collections::HashSet::new();
        for b in min_bias..=upper {
            let breakover = count_for_bias(bias_loss, rc.nbits, bias_type, b);
            if !seen.insert(breakover) {
                continue;
            }
            if breakover <= watermark || breakover > current_count {
                continue;
            }
            out.push(MeasureCell {
                bias_type,
                bias_position: position,
                bias_size: b,
                signature_count: breakover,
                normalized,
                eliminate_alpha,
                centering: centering_for(bias_type, position, normalized),
                reconcile_orientation: reconcile_orientation_for(
                    bias_type,
                    position,
                    source_normalized,
                ),
            });
        }
    };

    let zero_prefix = if source_normalized {
        rc.zero_prefix_norm
    } else {
        rc.zero_prefix
    };
    let zero_suffix = if source_normalized {
        rc.zero_suffix_norm
    } else {
        rc.zero_suffix
    };
    if let Some(loss) = zero_prefix {
        add(
            BiasType::Zero,
            BiasPosition::Prefix,
            source_normalized,
            loss.bias_loss,
            loss.min_bias,
            true,
            &mut out,
        );
    }
    if let Some(loss) = zero_suffix {
        add(
            BiasType::Zero,
            BiasPosition::Suffix,
            source_normalized,
            loss.bias_loss,
            loss.min_bias,
            true,
            &mut out,
        );
    }
    if let Some(loss) = rc.common_prefix {
        add(
            BiasType::Common,
            BiasPosition::Prefix,
            false,
            loss.bias_loss,
            loss.min_bias,
            true,
            &mut out,
        );
    }
    if let Some(loss) = rc.common_suffix {
        add(
            BiasType::Common,
            BiasPosition::Suffix,
            false,
            loss.bias_loss,
            loss.min_bias,
            true,
            &mut out,
        );
    }
    if rc.offset_step > 0 {
        if let Some(loss) = rc.offset_zero {
            let mut o = rc.offset_step;
            while o < rc.nbits - loss.min_bias {
                add(
                    BiasType::Zero,
                    BiasPosition::Offset(o),
                    false,
                    loss.bias_loss,
                    loss.min_bias,
                    false,
                    &mut out,
                );
                o += rc.offset_step;
            }
        }
        if let Some(loss) = rc.offset_common {
            let mut o = rc.offset_step;
            while o < rc.nbits - loss.min_bias {
                add(
                    BiasType::Common,
                    BiasPosition::Offset(o),
                    false,
                    loss.bias_loss,
                    loss.min_bias,
                    false,
                    &mut out,
                );
                o += rc.offset_step;
            }
        }
    }
    out
}

pub fn max_cap(rc: &ResolvedCurve) -> u32 {
    let sentinel = 1 << 20;
    let mut m = 0;
    for normalized in [false, true] {
        for c in feasible(rc, normalized, 0, sentinel) {
            m = m.max(c.signature_count);
        }
    }
    m
}

pub fn measurement_cells(rc: &ResolvedCurve) -> Vec<MeasureCell> {
    let cap = max_cap(rc);
    let mut seen = std::collections::HashSet::new();
    let mut cells = Vec::new();
    for normalized in [false, true] {
        for count in 1..=cap {
            for c in feasible(rc, normalized, 0, count) {
                if seen.insert(c.canonical()) {
                    cells.push(c);
                }
            }
        }
    }
    cells
}
