use hnp::Reducer;
use serde_json::{json, Value};

#[derive(Debug, Clone, PartialEq)]
pub enum ReductionSpec {
    Flatter {
        rhf: Option<f64>,
    },
    Lll {
        delta: Option<f64>,
        eta: Option<f64>,
    },
    Bkz {
        block_size: u32,
        max_loops: Option<u32>,
        precision: Option<u32>,
    },
}

impl ReductionSpec {
    pub fn name(&self) -> &'static str {
        match self {
            ReductionSpec::Flatter { .. } => "flatter",
            ReductionSpec::Lll { .. } => "lll",
            ReductionSpec::Bkz { .. } => "bkz",
        }
    }

    pub fn params_json(&self) -> Value {
        let mut obj = serde_json::Map::new();
        let put_f64 = |obj: &mut serde_json::Map<String, Value>, k: &str, v: Option<f64>| {
            if let Some(v) = v {
                obj.insert(k.into(), json!(v));
            }
        };
        let put_u32 = |obj: &mut serde_json::Map<String, Value>, k: &str, v: Option<u32>| {
            if let Some(v) = v {
                obj.insert(k.into(), json!(v));
            }
        };
        match self {
            ReductionSpec::Flatter { rhf } => put_f64(&mut obj, "rhf", *rhf),
            ReductionSpec::Lll { delta, eta } => {
                put_f64(&mut obj, "delta", *delta);
                put_f64(&mut obj, "eta", *eta);
            }
            ReductionSpec::Bkz {
                block_size,
                max_loops,
                precision,
            } => {
                obj.insert("block_size".into(), json!(block_size));
                put_u32(&mut obj, "max_loops", *max_loops);
                put_u32(&mut obj, "precision", *precision);
            }
        }
        Value::Object(obj)
    }

    pub fn to_reducer(&self) -> Box<dyn Reducer> {
        lattice_ffi::reducer_from_params(self.name(), &self.params_json())
            .expect("params_json always emits exactly the keys reducer_from_params requires")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn to_reducer_for_bkz_retries_the_babai_loop() {
        use curve_ops::Curve;
        use hnp::{
            build_ecdsa_hnp, solve_ecdsa, BiasPosition, BiasType, HnpOptions, NonceBias, Outcome,
        };
        use rand::SeedableRng;

        let bias = NonceBias {
            size: 200,
            position: BiasPosition::Prefix,
            bias_type: BiasType::Zero,
        };
        let mut rng = rand_chacha::ChaCha20Rng::seed_from_u64(0);
        let bundle =
            crate::synth::synth_ecdsa_bundle(Curve::Secp256k1, &bias, 4, &mut rng).unwrap();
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
        let reducer = ReductionSpec::Bkz {
            block_size: 20,
            max_loops: None,
            precision: None,
        }
        .to_reducer();
        let out = solve_ecdsa(&inst, reducer.as_ref(), Curve::Secp256k1, &bundle.pubkey).unwrap();
        assert_eq!(out, Outcome::Success(bundle.private_key));
    }

    #[test]
    fn params_json_matches_seed_loader_shape() {
        assert_eq!(
            ReductionSpec::Flatter { rhf: None }.params_json(),
            json!({})
        );
        assert_eq!(
            ReductionSpec::Flatter { rhf: Some(1.025) }.params_json(),
            json!({"rhf": 1.025})
        );
        assert_eq!(
            ReductionSpec::Lll {
                delta: None,
                eta: None
            }
            .params_json(),
            json!({})
        );
        assert_eq!(
            ReductionSpec::Lll {
                delta: Some(0.99),
                eta: Some(0.51)
            }
            .params_json(),
            json!({"delta": 0.99, "eta": 0.51})
        );
        assert_eq!(
            ReductionSpec::Bkz {
                block_size: 30,
                max_loops: None,
                precision: None
            }
            .params_json(),
            json!({"block_size": 30})
        );
        assert_eq!(
            ReductionSpec::Bkz {
                block_size: 30,
                max_loops: Some(1),
                precision: Some(0)
            }
            .params_json(),
            json!({"block_size": 30, "max_loops": 1, "precision": 0})
        );
    }

    #[test]
    fn to_reducer_round_trips_through_the_decoder_for_every_variant() {
        for spec in [
            ReductionSpec::Flatter { rhf: None },
            ReductionSpec::Flatter { rhf: Some(1.03) },
            ReductionSpec::Lll {
                delta: None,
                eta: None,
            },
            ReductionSpec::Lll {
                delta: Some(0.99),
                eta: Some(0.501),
            },
            ReductionSpec::Bkz {
                block_size: 8,
                max_loops: None,
                precision: None,
            },
            ReductionSpec::Bkz {
                block_size: 8,
                max_loops: Some(1),
                precision: Some(128),
            },
        ] {
            assert!(
                lattice_ffi::reducer_from_params(spec.name(), &spec.params_json()).is_ok(),
                "{} did not round-trip",
                spec.name()
            );
        }
    }

    #[test]
    fn name_matches_seed_loader_reductions() {
        assert_eq!(ReductionSpec::Flatter { rhf: None }.name(), "flatter");
        assert_eq!(
            ReductionSpec::Lll {
                delta: None,
                eta: None
            }
            .name(),
            "lll"
        );
        assert_eq!(
            ReductionSpec::Bkz {
                block_size: 1,
                max_loops: None,
                precision: None
            }
            .name(),
            "bkz"
        );
    }
}
