use curve_ops::Curve;
use hnp::{
    build_ecdsa_hnp, build_schnorr_hnp, solve_ecdsa, solve_schnorr, BiasPosition, BiasType,
    EcdsaSample, HnpOptions, NonceBias, Outcome, Reducer, SchnorrSample,
};
use lattice_ffi::reducer_from_params;
use num_bigint::BigUint;
use serde_json::Value;

const CORPUS: &str = include_str!("../../../parity-corpus/corpus.jsonl");

fn hexb(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|j| u8::from_str_radix(&s[j..j + 2], 16).unwrap())
        .collect()
}

fn hexu(s: &str) -> BigUint {
    BigUint::from_bytes_be(&hexb(s))
}

fn curve_of(name: &str) -> Curve {
    Curve::from_canonical_name(name).unwrap_or_else(|| panic!("unknown curve {name}"))
}

fn reducer_of(e: &Value) -> Box<dyn Reducer> {
    let name = e["reduction"].as_str().unwrap();
    reducer_from_params(name, &e["reduction_params"])
        .unwrap_or_else(|err| panic!("corpus reduction {name:?}: {err}"))
}

fn bias_of(e: &Value) -> NonceBias {
    let pos = e["bias_position"].as_str().unwrap();
    let typ = e["bias_type"].as_str().unwrap();
    NonceBias {
        size: e["bias_size"].as_u64().unwrap() as u32,
        position: BiasPosition::from_canonical_name(pos)
            .unwrap_or_else(|| panic!("unknown bias position {pos}")),
        bias_type: BiasType::from_canonical_name(typ)
            .unwrap_or_else(|| panic!("unknown bias type {typ}")),
    }
}

#[test]
fn corpus_recovers_every_key() {
    let mut count = 0;
    for line in CORPUS.lines().filter(|l| !l.trim().is_empty()) {
        let e: Value = serde_json::from_str(line).unwrap();
        let curve = curve_of(e["curve"].as_str().unwrap());
        let bias = bias_of(&e);
        let opts = HnpOptions {
            centering: e["centering"].as_bool().unwrap(),
            eliminate_alpha: e["eliminate_alpha"].as_bool().unwrap(),
        };
        let reducer = reducer_of(&e);
        let key = hexu(e["expected_recovered_key"].as_str().unwrap());
        let label = format!(
            "{} {} {}-{} centering={} elim={} {}",
            e["curve"],
            e["algo"],
            e["bias_type"],
            e["bias_position"],
            opts.centering,
            opts.eliminate_alpha,
            e["reduction"]
        );

        let out = if e["algo"] == "ECDSA" {
            let samples: Vec<EcdsaSample> = e["sigs"]
                .as_array()
                .unwrap()
                .iter()
                .map(|s| EcdsaSample {
                    h: hexu(s["h"].as_str().unwrap()),
                    r: hexu(s["r"].as_str().unwrap()),
                    s: hexu(s["s"].as_str().unwrap()),
                })
                .collect();
            let inst = build_ecdsa_hnp(curve, &samples, &bias, opts).unwrap();
            let pub_pt = curve
                .sec1_decompress(&hexb(e["pubkey"].as_str().unwrap()))
                .unwrap();
            solve_ecdsa(&inst, reducer.as_ref(), curve, &pub_pt).unwrap()
        } else {
            let samples: Vec<SchnorrSample> = e["sigs"]
                .as_array()
                .unwrap()
                .iter()
                .map(|s| SchnorrSample {
                    h: hexu(s["h"].as_str().unwrap()),
                    r: hexu(s["r"].as_str().unwrap()),
                    s: hexu(s["s"].as_str().unwrap()),
                })
                .collect();
            let pubkey_x = hexu(e["pubkey_x"].as_str().unwrap());
            let inst = build_schnorr_hnp(curve, &samples, &pubkey_x, &bias, opts).unwrap();
            solve_schnorr(&inst, reducer.as_ref(), curve, &pubkey_x).unwrap()
        };

        assert_eq!(out, Outcome::Success(key), "parity mismatch for [{label}]");
        count += 1;
    }
    assert!(
        count >= 32,
        "expected the full corpus (28 ECDSA + 4 Schnorr), saw {count} entries"
    );
}
