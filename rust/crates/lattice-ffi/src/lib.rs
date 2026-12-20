use std::fmt;

use hnp::{ReduceError, Reducer};
use num_bigint::BigInt;
use serde_json::Value;

#[cxx::bridge(namespace = "lattice_ffi")]
mod ffi {
    unsafe extern "C++" {
        include!("shim.h");

        fn reduce_flatter(matrix: &str, rhf: f64) -> Result<String>;
        fn reduce_lll(matrix: &str, delta: f64, eta: f64) -> Result<String>;
        fn reduce_bkz(
            matrix: &str,
            block_size: u32,
            max_loops: u32,
            precision: u32,
        ) -> Result<String>;
    }
}

pub struct FlatterReducer {
    pub rhf: Option<f64>,
}

pub struct LllReducer {
    pub delta: Option<f64>,
    pub eta: Option<f64>,
}

pub struct BkzReducer {
    pub block_size: u32,
    pub max_loops: Option<u32>,
    pub precision: Option<u32>,
}

impl Reducer for FlatterReducer {
    fn reduce(&self, basis: &[Vec<BigInt>]) -> Result<Vec<Vec<BigInt>>, ReduceError> {
        let rhf = self.rhf.unwrap_or(0.0);
        let out = ffi::reduce_flatter(&to_fplll(basis), rhf).map_err(ffi_err)?;
        from_fplll(&out)
    }
}

impl Reducer for LllReducer {
    fn reduce(&self, basis: &[Vec<BigInt>]) -> Result<Vec<Vec<BigInt>>, ReduceError> {
        let delta = self.delta.unwrap_or(0.0);
        let eta = self.eta.unwrap_or(0.0);
        let out = ffi::reduce_lll(&to_fplll(basis), delta, eta).map_err(ffi_err)?;
        from_fplll(&out)
    }
}

impl Reducer for BkzReducer {
    fn reduce(&self, basis: &[Vec<BigInt>]) -> Result<Vec<Vec<BigInt>>, ReduceError> {
        let max_loops = self.max_loops.unwrap_or(0);
        let precision = self.precision.unwrap_or(0);
        let out = ffi::reduce_bkz(&to_fplll(basis), self.block_size, max_loops, precision)
            .map_err(ffi_err)?;
        from_fplll(&out)
    }
}

pub struct BabaiRetryBkz {
    pub primary: BkzReducer,
}

impl Reducer for BabaiRetryBkz {
    fn reduce(&self, basis: &[Vec<BigInt>]) -> Result<Vec<Vec<BigInt>>, ReduceError> {
        match self.primary.reduce(basis) {
            Err(e) if is_babai_loop(&e) => BkzReducer {
                block_size: self.primary.block_size,
                max_loops: self.primary.max_loops,
                precision: Some(babai_retry_precision(basis)),
            }
            .reduce(basis),
            other => other,
        }
    }
}

fn is_babai_loop(e: &ReduceError) -> bool {
    e.0.contains("infinite loop in babai")
}

fn babai_retry_precision(basis: &[Vec<BigInt>]) -> u32 {
    basis
        .iter()
        .flatten()
        .map(|x| x.bits())
        .max()
        .expect("babai retry runs on the non-empty basis that just looped") as u32
}

fn ffi_err(e: cxx::Exception) -> ReduceError {
    ReduceError(e.what().to_string())
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ReducerSpecError {
    UnknownReduction(String),
    MissingParam { reduction: String, param: String },
    BadParam { reduction: String, param: String },
}

impl fmt::Display for ReducerSpecError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ReducerSpecError::UnknownReduction(s) => {
                write!(f, "unknown reduction {s:?} (want flatter|lll|bkz)")
            }
            ReducerSpecError::MissingParam { reduction, param } => {
                write!(f, "reduction {reduction:?} requires param {param:?}")
            }
            ReducerSpecError::BadParam { reduction, param } => {
                write!(
                    f,
                    "reduction {reduction:?} param {param:?} is not the expected number"
                )
            }
        }
    }
}

impl std::error::Error for ReducerSpecError {}

pub fn reducer_from_params(
    name: &str,
    params: &Value,
) -> Result<Box<dyn Reducer>, ReducerSpecError> {
    match name {
        "flatter" => Ok(Box::new(FlatterReducer {
            rhf: optional_f64_param(name, params, "rhf")?,
        })),
        "lll" => Ok(Box::new(LllReducer {
            delta: optional_f64_param(name, params, "delta")?,
            eta: optional_f64_param(name, params, "eta")?,
        })),
        "bkz" => Ok(Box::new(BabaiRetryBkz {
            primary: bkz_reducer_from_params(params)?,
        })),
        other => Err(ReducerSpecError::UnknownReduction(other.to_string())),
    }
}

fn bkz_reducer_from_params(params: &Value) -> Result<BkzReducer, ReducerSpecError> {
    Ok(BkzReducer {
        block_size: u32_param("bkz", params, "block_size")?,
        max_loops: optional_u32_param("bkz", params, "max_loops")?,
        precision: optional_u32_param("bkz", params, "precision")?,
    })
}

fn optional_f64_param(
    reduction: &str,
    params: &Value,
    key: &str,
) -> Result<Option<f64>, ReducerSpecError> {
    match params.get(key) {
        None => Ok(None),
        Some(v) => v
            .as_f64()
            .map(Some)
            .ok_or_else(|| ReducerSpecError::BadParam {
                reduction: reduction.to_string(),
                param: key.to_string(),
            }),
    }
}

fn u32_param(reduction: &str, params: &Value, key: &str) -> Result<u32, ReducerSpecError> {
    match params.get(key) {
        None => Err(ReducerSpecError::MissingParam {
            reduction: reduction.to_string(),
            param: key.to_string(),
        }),
        Some(v) => v
            .as_u64()
            .and_then(|n| u32::try_from(n).ok())
            .ok_or_else(|| ReducerSpecError::BadParam {
                reduction: reduction.to_string(),
                param: key.to_string(),
            }),
    }
}

fn optional_u32_param(
    reduction: &str,
    params: &Value,
    key: &str,
) -> Result<Option<u32>, ReducerSpecError> {
    match params.get(key) {
        None => Ok(None),
        Some(v) => v
            .as_u64()
            .and_then(|n| u32::try_from(n).ok())
            .map(Some)
            .ok_or_else(|| ReducerSpecError::BadParam {
                reduction: reduction.to_string(),
                param: key.to_string(),
            }),
    }
}

fn to_fplll(basis: &[Vec<BigInt>]) -> String {
    let mut s = String::from("[");
    for row in basis {
        s.push('[');
        for (j, e) in row.iter().enumerate() {
            if j > 0 {
                s.push(' ');
            }
            s.push_str(&e.to_string());
        }
        s.push_str("]\n");
    }
    s.push(']');
    s
}

fn from_fplll(s: &str) -> Result<Vec<Vec<BigInt>>, ReduceError> {
    let mut rows = Vec::new();
    for part in s.split('[') {
        let Some(end) = part.find(']') else { continue };
        let toks: Result<Vec<BigInt>, _> = part[..end]
            .split_whitespace()
            .map(|t| t.parse::<BigInt>())
            .collect();
        let toks = toks.map_err(|e| ReduceError(format!("FPLLL parse error: {e}")))?;
        if !toks.is_empty() {
            rows.push(toks);
        }
    }
    if rows.is_empty() {
        return Err(ReduceError("reducer returned an empty basis".into()));
    }
    Ok(rows)
}

#[cfg(test)]
mod tests {
    use super::*;
    use curve_ops::Curve;
    use hnp::{
        build_ecdsa_hnp, solve_ecdsa, BiasPosition, BiasType, HnpOptions, NonceBias, Outcome,
    };
    use num_bigint::BigUint;
    use rand::SeedableRng;
    use rand_chacha::ChaCha20Rng;
    use tools::synth::synth_ecdsa_bundle;

    static FFI_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
    fn ffi_guard() -> std::sync::MutexGuard<'static, ()> {
        FFI_LOCK.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn small_instance() -> (hnp::HnpInstance, curve_ops::AffinePoint, BigUint) {
        let bias = NonceBias {
            size: 200,
            position: BiasPosition::Prefix,
            bias_type: BiasType::Zero,
        };
        let mut rng = ChaCha20Rng::seed_from_u64(42);
        let bundle = synth_ecdsa_bundle(Curve::Secp256k1, &bias, 4, &mut rng).unwrap();
        let inst = build_ecdsa_hnp(
            Curve::Secp256k1,
            &bundle.samples,
            &bias,
            HnpOptions {
                centering: true,
                eliminate_alpha: true,
            },
        )
        .unwrap();
        (inst, bundle.pubkey, bundle.private_key)
    }

    fn bkz_instance() -> (hnp::HnpInstance, curve_ops::AffinePoint, BigUint) {
        let bias = NonceBias {
            size: 60,
            position: BiasPosition::Prefix,
            bias_type: BiasType::Zero,
        };
        let mut rng = ChaCha20Rng::seed_from_u64(43);
        let bundle = synth_ecdsa_bundle(Curve::Secp256k1, &bias, 8, &mut rng).unwrap();
        let inst = build_ecdsa_hnp(
            Curve::Secp256k1,
            &bundle.samples,
            &bias,
            HnpOptions {
                centering: true,
                eliminate_alpha: true,
            },
        )
        .unwrap();
        (inst, bundle.pubkey, bundle.private_key)
    }

    #[test]
    fn reducer_from_params_builds_a_flatter_reducer_that_recovers() {
        let _ffi = ffi_guard();
        let (inst, pub_pt, key) = small_instance();
        let reducer = reducer_from_params("flatter", &serde_json::json!({})).unwrap();
        let out = solve_ecdsa(&inst, reducer.as_ref(), Curve::Secp256k1, &pub_pt).unwrap();
        assert_eq!(out, Outcome::Success(key));
    }

    #[test]
    fn reducer_from_params_accepts_explicit_flatter_rhf() {
        let _ffi = ffi_guard();
        let (inst, pub_pt, key) = small_instance();
        let reducer = reducer_from_params("flatter", &serde_json::json!({ "rhf": 1.025 })).unwrap();
        let out = solve_ecdsa(&inst, reducer.as_ref(), Curve::Secp256k1, &pub_pt).unwrap();
        assert_eq!(out, Outcome::Success(key));
    }

    #[test]
    fn reducer_from_params_rejects_a_non_numeric_flatter_rhf() {
        assert!(matches!(
            reducer_from_params("flatter", &serde_json::json!({ "rhf": "nope" })),
            Err(ReducerSpecError::BadParam { param, .. }) if param == "rhf"
        ));
    }

    #[test]
    fn reducer_from_params_rejects_an_unknown_reduction() {
        let err = reducer_from_params("nope", &serde_json::json!({}))
            .err()
            .unwrap();
        assert_eq!(err, ReducerSpecError::UnknownReduction("nope".into()));
    }

    #[test]
    fn reducer_from_params_accepts_empty_params_for_every_reduction_with_a_full_default_set() {
        assert!(reducer_from_params("flatter", &serde_json::json!({})).is_ok());
        assert!(reducer_from_params("lll", &serde_json::json!({})).is_ok());
        assert!(matches!(
            reducer_from_params("bkz", &serde_json::json!({})),
            Err(ReducerSpecError::MissingParam { param, .. }) if param == "block_size"
        ));
    }

    #[test]
    fn reducer_from_params_rejects_typed_mismatches_on_optional_params() {
        assert!(matches!(
            reducer_from_params("lll", &serde_json::json!({ "delta": "nope" })),
            Err(ReducerSpecError::BadParam { param, .. }) if param == "delta"
        ));
        assert!(matches!(
            reducer_from_params("bkz", &serde_json::json!({ "block_size": 8, "max_loops": -1 })),
            Err(ReducerSpecError::BadParam { param, .. }) if param == "max_loops"
        ));
    }

    #[test]
    fn fplll_format_round_trips() {
        let basis = vec![
            vec![BigInt::from(1), BigInt::from(-2)],
            vec![BigInt::from(3), BigInt::from(40)],
        ];
        assert_eq!(from_fplll(&to_fplll(&basis)).unwrap(), basis);
    }

    #[test]
    fn flatter_recovers_the_key() {
        let _ffi = ffi_guard();
        let (inst, pub_pt, key) = small_instance();
        let out = solve_ecdsa(
            &inst,
            &FlatterReducer { rhf: None },
            Curve::Secp256k1,
            &pub_pt,
        )
        .unwrap();
        assert_eq!(out, Outcome::Success(key));
    }

    #[test]
    fn lll_recovers_the_key() {
        let _ffi = ffi_guard();
        let (inst, pub_pt, key) = small_instance();
        let out = solve_ecdsa(
            &inst,
            &LllReducer {
                delta: None,
                eta: None,
            },
            Curve::Secp256k1,
            &pub_pt,
        )
        .unwrap();
        assert_eq!(out, Outcome::Success(key));
    }

    #[test]
    fn bkz_recovers_the_key() {
        let _ffi = ffi_guard();
        let (inst, pub_pt, key) = bkz_instance();
        let out = solve_ecdsa(
            &inst,
            &BkzReducer {
                block_size: 20,
                max_loops: Some(1),
                precision: None,
            },
            Curve::Secp256k1,
            &pub_pt,
        )
        .unwrap();
        assert_eq!(out, Outcome::Success(key));
    }

    fn babai_looping_instance() -> (hnp::HnpInstance, curve_ops::AffinePoint, BigUint) {
        let bias = NonceBias {
            size: 200,
            position: BiasPosition::Prefix,
            bias_type: BiasType::Zero,
        };
        let mut rng = ChaCha20Rng::seed_from_u64(0);
        let bundle = synth_ecdsa_bundle(Curve::Secp256k1, &bias, 4, &mut rng).unwrap();
        let inst = build_ecdsa_hnp(
            Curve::Secp256k1,
            &bundle.samples,
            &bias,
            HnpOptions {
                centering: true,
                eliminate_alpha: true,
            },
        )
        .unwrap();
        (inst, bundle.pubkey, bundle.private_key)
    }

    #[test]
    fn babai_retry_recovers_where_bare_bkz_loops() {
        let _ffi = ffi_guard();
        let (inst, pub_pt, key) = babai_looping_instance();
        let bare = BkzReducer {
            block_size: 20,
            max_loops: None,
            precision: None,
        };
        let err = solve_ecdsa(&inst, &bare, Curve::Secp256k1, &pub_pt).unwrap_err();
        assert!(
            err.0.contains("infinite loop in babai"),
            "expected the babai loop, got: {}",
            err.0
        );
        let retry = BabaiRetryBkz { primary: bare };
        let out = solve_ecdsa(&inst, &retry, Curve::Secp256k1, &pub_pt).unwrap();
        assert_eq!(out, Outcome::Success(key));
    }

    #[test]
    fn babai_retry_is_transparent_when_the_primary_succeeds() {
        let _ffi = ffi_guard();
        let (inst, pub_pt, key) = bkz_instance();
        let bare = BkzReducer {
            block_size: 20,
            max_loops: Some(1),
            precision: None,
        };
        let bare_out = solve_ecdsa(&inst, &bare, Curve::Secp256k1, &pub_pt).unwrap();
        assert_eq!(bare_out, Outcome::Success(key.clone()));
        let retry_out = solve_ecdsa(
            &inst,
            &BabaiRetryBkz { primary: bare },
            Curve::Secp256k1,
            &pub_pt,
        )
        .unwrap();
        assert_eq!(
            retry_out,
            Outcome::Success(key),
            "wrapper must not perturb a clean reduction"
        );
    }

    #[test]
    fn reducer_from_params_wraps_bkz_with_babai_retry() {
        let _ffi = ffi_guard();
        let (inst, pub_pt, key) = babai_looping_instance();
        let bare = BkzReducer {
            block_size: 20,
            max_loops: None,
            precision: None,
        };
        let bare_err = solve_ecdsa(&inst, &bare, Curve::Secp256k1, &pub_pt).unwrap_err();
        assert!(
            bare_err.0.contains("infinite loop in babai"),
            "bare BkzReducer must keep looping, got: {}",
            bare_err.0
        );
        let wrapped = reducer_from_params("bkz", &serde_json::json!({ "block_size": 20 })).unwrap();
        let out = solve_ecdsa(&inst, wrapped.as_ref(), Curve::Secp256k1, &pub_pt).unwrap();
        assert_eq!(out, Outcome::Success(key));
    }

    #[test]
    fn babai_retry_precision_scales_to_a_wider_curve() {
        let _ffi = ffi_guard();
        let curve = Curve::Secp384r1;
        let bias = NonceBias {
            size: 256,
            position: BiasPosition::Prefix,
            bias_type: BiasType::Zero,
        };
        let mut rng = ChaCha20Rng::seed_from_u64(0);
        let bundle = synth_ecdsa_bundle(curve, &bias, 8, &mut rng).unwrap();
        let inst = build_ecdsa_hnp(
            curve,
            &bundle.samples,
            &bias,
            HnpOptions {
                centering: true,
                eliminate_alpha: true,
            },
        )
        .unwrap();
        let bare = BkzReducer {
            block_size: 20,
            max_loops: None,
            precision: None,
        };
        assert!(
            solve_ecdsa(&inst, &bare, curve, &bundle.pubkey)
                .unwrap_err()
                .0
                .contains("infinite loop in babai"),
            "the wider-curve cell must babai-loop at double precision"
        );
        let out = solve_ecdsa(
            &inst,
            &BabaiRetryBkz { primary: bare },
            curve,
            &bundle.pubkey,
        )
        .unwrap();
        assert_eq!(out, Outcome::Success(bundle.private_key));
    }
}
