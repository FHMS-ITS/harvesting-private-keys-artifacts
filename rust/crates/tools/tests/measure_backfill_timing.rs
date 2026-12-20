use std::fs;
use std::path::PathBuf;

use curve_ops::eddsa::EddsaCurve;
use curve_ops::Curve;
use hnp::{BiasPosition, BiasType};
use rand::SeedableRng;
use sha2::{Digest, Sha256};
use tools::cellargs::Algo;
use tools::measure::cells::{self, Config, MeasureCell};
use tools::measure::cli::{MeasureAlgo, MeasureArgs, MeasureCurve};
use tools::measure::output::OutputCell;
use tools::reduction::ReductionSpec;

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../..")
}

fn hex_sha256_of(bytes: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(bytes);
    hex::encode(h.finalize())
}

fn cells_hash(cells: &[MeasureCell]) -> (usize, String) {
    let mut lines: Vec<String> = cells.iter().map(MeasureCell::canonical).collect();
    lines.sort();
    let mut h = Sha256::new();
    for l in &lines {
        h.update(l.as_bytes());
        h.update(b"\n");
    }
    (cells.len(), hex::encode(h.finalize()))
}

fn resolve_fixture_curve(cfg: &Config, name: &str, algo: &str) -> cells::ResolvedCurve {
    if let Some(curve) = Curve::from_canonical_name(name) {
        return cfg.resolve(curve, algo);
    }
    let eddsa = match name {
        "EDWARDS25519" => EddsaCurve::Ed25519,
        "EDWARDS448" => EddsaCurve::Ed448,
        other => panic!("unknown fixture curve {other}"),
    };
    cfg.resolve_eddsa(eddsa, algo)
}

#[test]
fn rust_feasible_mirror_matches_go_fixture() {
    let root = repo_root();
    let fixture: serde_json::Value = serde_json::from_slice(
        &fs::read(root.join("scripts/backfill_estimate/testdata/feasible-fixture.json"))
            .expect("read fixture"),
    )
    .expect("parse fixture");

    let config_rel = fixture["config_path"].as_str().expect("config_path");
    let config_bytes = fs::read(root.join(config_rel)).expect("read config");
    assert_eq!(
        hex_sha256_of(&config_bytes),
        fixture["config_sha256"].as_str().unwrap(),
        "config_sha256 mismatch — fixture is stale vs params.json"
    );

    let cfg = Config::load_bytes(&config_bytes).expect("load config");
    let cases = fixture["cases"].as_array().expect("cases");
    assert!(!cases.is_empty());
    for case in cases {
        let normalized = case["normalized"].as_bool().unwrap();
        let count = case["current_count"].as_u64().unwrap() as u32;
        let watermark = case["watermark"].as_u64().unwrap() as u32;
        let rc = resolve_fixture_curve(
            &cfg,
            case["curve"].as_str().unwrap(),
            case["algo"].as_str().unwrap(),
        );
        let cells = cells::feasible(&rc, normalized, watermark, count);
        let (n, sha) = cells_hash(&cells);
        assert_eq!(
            n as u64,
            case["cell_count"].as_u64().unwrap(),
            "cell_count mismatch: {} norm={normalized} count={count}",
            case["curve"]
        );
        assert_eq!(
            sha,
            case["cells_sha256"].as_str().unwrap(),
            "cells_sha256 mismatch: {} norm={normalized} count={count}",
            case["curve"]
        );
    }
}

#[test]
fn count_for_bias_matches_go_anchor() {
    assert_eq!(cells::count_for_bias(2.0, 256, BiasType::Zero, 6), 64);
    assert_eq!(cells::count_for_bias(2.0, 256, BiasType::Common, 6), 65);
    let cap = cells::cap_count(2.0, 256, BiasType::Zero, 6);
    assert_eq!(cap, 64);
    assert!(cells::count_for_bias(2.0, 256, BiasType::Zero, 7) <= cap);
}

#[test]
fn measurement_cells_are_the_lower_triangle() {
    let cfg = Config::load_bytes(&fs::read(repo_root().join("config/attack-params.json")).unwrap())
        .unwrap();
    let rc = cfg.resolve(Curve::Secp256k1, "ECDSA");
    let cells = cells::measurement_cells(&rc);
    assert!(!cells.is_empty());
    let cap = cells::max_cap(&rc);
    for c in &cells {
        assert!(
            c.signature_count <= cap,
            "count {} > maxCAP {cap}",
            c.signature_count
        );
        assert!(c.bias_size > 0 && c.signature_count > 0);
    }
}

fn cheap_cell(bias_type: BiasType, position: BiasPosition) -> MeasureCell {
    MeasureCell {
        bias_type,
        bias_position: position,
        bias_size: 200,
        signature_count: 4,
        normalized: false,
        eliminate_alpha: !matches!(position, BiasPosition::Offset(_)),
        centering: false,
        reconcile_orientation: false,
    }
}

#[test]
fn measure_full_attempt_runs_each_path() {
    use tools::measure::fullattempt::measure_full_attempt;
    let red = ReductionSpec::Flatter { rhf: None };
    let k1 = MeasureCurve::Weierstrass(Curve::Secp256k1);
    let ecdsa = measure_full_attempt(
        &cheap_cell(BiasType::Zero, BiasPosition::Prefix),
        k1,
        MeasureAlgo::Ecdsa,
        &red,
        2,
        1,
    )
    .expect("ecdsa full attempt");
    assert!(ecdsa > std::time::Duration::ZERO);

    let schnorr = measure_full_attempt(
        &cheap_cell(BiasType::Zero, BiasPosition::Prefix),
        k1,
        MeasureAlgo::Schnorr,
        &red,
        2,
        1,
    )
    .expect("schnorr full attempt");
    assert!(schnorr > std::time::Duration::ZERO);

    let mut offset_cell = cheap_cell(BiasType::Zero, BiasPosition::Offset(64));
    offset_cell.bias_size = 180;
    let offset = measure_full_attempt(&offset_cell, k1, MeasureAlgo::Ecdsa, &red, 2, 1)
        .expect("ecdsa offset full attempt");
    assert!(offset > std::time::Duration::ZERO);

    let ed = MeasureCurve::Eddsa(EddsaCurve::Ed25519);
    let eddsa = measure_full_attempt(
        &cheap_cell(BiasType::Zero, BiasPosition::Prefix),
        ed,
        MeasureAlgo::Eddsa,
        &red,
        2,
        1,
    )
    .expect("eddsa full attempt");
    assert!(eddsa > std::time::Duration::ZERO);
}

#[test]
fn measure_full_attempt_is_at_least_reduction_only() {
    use tools::cellspec::CellSpec;
    use tools::measure::fullattempt::measure_full_attempt;
    use tools::search::measure_unbiased_reduction;
    let red = ReductionSpec::Flatter { rhf: None };
    let cell = cheap_cell(BiasType::Zero, BiasPosition::Prefix);
    let full = measure_full_attempt(
        &cell,
        MeasureCurve::Weierstrass(Curve::Secp256k1),
        MeasureAlgo::Ecdsa,
        &red,
        5,
        7,
    )
    .expect("full")
    .as_secs_f64();
    let spec = CellSpec {
        curve: Curve::Secp256k1,
        algo: Algo::Ecdsa,
        bias_type: BiasType::Zero,
        bias_position: BiasPosition::Prefix,
        eliminate_alpha: true,
        reduction: red,
        normalized: false,
    };
    let mut reduction_only = f64::INFINITY;
    let mut rng = rand_chacha::ChaCha20Rng::seed_from_u64(7);
    for _ in 0..5 {
        reduction_only = reduction_only.min(
            measure_unbiased_reduction(&spec, cell.signature_count, cell.bias_size, &mut rng)
                .expect("reduction-only"),
        );
    }
    assert!(full > 0.0 && reduction_only > 0.0);
    assert!(
        full >= 0.75 * reduction_only,
        "full {full} < 0.75 * reduction {reduction_only}"
    );
}

#[test]
fn measure_snapshot_decode_positive_and_rejects_zero() {
    use tools::measure::overhead::measure_snapshot_decode;
    let k1 = MeasureCurve::Weierstrass(Curve::Secp256k1);
    let big = measure_snapshot_decode(k1, MeasureAlgo::Ecdsa, 64, 3, 1).expect("decode 64");
    assert!(big > std::time::Duration::ZERO);
    assert!(measure_snapshot_decode(k1, MeasureAlgo::Ecdsa, 0, 3, 1).is_err());
}

#[test]
fn run_writes_a_parseable_table() {
    let dir = tempfile::tempdir().unwrap();
    let config_path = dir.path().join("params.json");
    fs::write(
        &config_path,
        r#"{"curves":{"SECP256K1":{
            "reduction":"flatter","reduction_params":{},
            "algos":{"ECDSA":{"end":{
                "zero_prefix":{"bias_loss":2,"min_bias":250},
                "zero_suffix":{"bias_loss":2,"min_bias":250},
                "common_prefix":{"bias_loss":2,"min_bias":250},
                "common_suffix":{"bias_loss":2,"min_bias":250},
                "zero_prefix_normalized":{"bias_loss":2,"min_bias":250},
                "zero_suffix_normalized":{"bias_loss":2,"min_bias":250}}}}}}}"#,
    )
    .unwrap();
    let out = dir.path().join("timing.json");
    let args = MeasureArgs {
        curve: "SECP256K1".into(),
        algo: "ECDSA".into(),
        reduction: "flatter".into(),
        rhf: None,
        delta: None,
        eta: None,
        block_size: None,
        max_loops: None,
        precision: None,
        config: config_path,
        reps: 1,
        out: out.clone(),
        seed: 0,
        jobs: Some(1),
        shards: None,
        only_unit: None,
        cells: None,
    };
    tools::measure::run(&args).expect("run");
    let table: serde_json::Value = serde_json::from_slice(&fs::read(&out).unwrap()).unwrap();
    assert_eq!(table["schema"], "bn.backfill.timing/v1");
    assert_eq!(table["curve"], "SECP256K1");
    assert!(!table["cells"].as_array().unwrap().is_empty());
    assert!(!table["per_job_overhead"].as_array().unwrap().is_empty());
    assert_eq!(
        table["provenance"]["measured_on"],
        "idle-fleet-down-min-of-reps"
    );
}

#[test]
fn run_writes_a_parseable_table_eddsa() {
    let dir = tempfile::tempdir().unwrap();
    let config_path = dir.path().join("params.json");
    fs::write(
        &config_path,
        r#"{"curves":{"EDWARDS25519":{
            "reduction":"flatter","reduction_params":{},
            "algos":{"EDDSA":{
                "end":{
                    "zero_prefix":{"bias_loss":2,"min_bias":248},
                    "zero_suffix":{"bias_loss":2,"min_bias":248},
                    "common_prefix":{"bias_loss":2,"min_bias":248},
                    "common_suffix":{"bias_loss":2,"min_bias":248}},
                "offset":{"step":8,
                    "zero":{"bias_loss":2,"min_bias":240},
                    "common":{"bias_loss":2,"min_bias":240}}}}}}}"#,
    )
    .unwrap();
    let out = dir.path().join("timing.json");
    let args = MeasureArgs {
        curve: "EDWARDS25519".into(),
        algo: "EDDSA".into(),
        reduction: "flatter".into(),
        rhf: None,
        delta: None,
        eta: None,
        block_size: None,
        max_loops: None,
        precision: None,
        config: config_path,
        reps: 1,
        out: out.clone(),
        seed: 0,
        jobs: Some(1),
        shards: None,
        only_unit: None,
        cells: None,
    };
    tools::measure::run(&args).expect("eddsa run");
    let table: serde_json::Value = serde_json::from_slice(&fs::read(&out).unwrap()).unwrap();
    assert_eq!(table["schema"], "bn.backfill.timing/v1");
    assert_eq!(table["curve"], "EDWARDS25519");
    assert_eq!(table["algo"], "EDDSA");
    assert!(!table["cells"].as_array().unwrap().is_empty());
    assert!(!table["per_job_overhead"].as_array().unwrap().is_empty());
}

fn tiny_cells_config(dir: &std::path::Path) -> (PathBuf, Vec<MeasureCell>) {
    let config_path = dir.join("params.json");
    fs::write(
        &config_path,
        r#"{"curves":{"SECP256K1":{
            "reduction":"flatter","reduction_params":{},
            "algos":{"ECDSA":{"end":{
                "zero_prefix":{"bias_loss":2,"min_bias":250},
                "zero_suffix":{"bias_loss":2,"min_bias":250},
                "common_prefix":{"bias_loss":2,"min_bias":250},
                "common_suffix":{"bias_loss":2,"min_bias":250},
                "zero_prefix_normalized":{"bias_loss":2,"min_bias":250},
                "zero_suffix_normalized":{"bias_loss":2,"min_bias":250}}}}}}}"#,
    )
    .unwrap();
    let cfg = Config::load_bytes(&fs::read(&config_path).unwrap()).unwrap();
    let cells = cells::measurement_cells(&cfg.resolve(Curve::Secp256k1, "ECDSA"));
    (config_path, cells)
}

fn cells_args(config: PathBuf, out: PathBuf, misslist: PathBuf) -> MeasureArgs {
    MeasureArgs {
        curve: "SECP256K1".into(),
        algo: "ECDSA".into(),
        reduction: "flatter".into(),
        rhf: None,
        delta: None,
        eta: None,
        block_size: None,
        max_loops: None,
        precision: None,
        config,
        reps: 1,
        out,
        seed: 0,
        jobs: Some(1),
        shards: None,
        only_unit: None,
        cells: Some(misslist),
    }
}

#[test]
fn cells_mode_measures_exactly_the_miss_list() {
    let dir = tempfile::tempdir().unwrap();
    let (config_path, all) = tiny_cells_config(dir.path());
    assert!(all.len() >= 2, "tiny config must yield >= 2 cells");
    let picked = &all[..2];

    let cell_json: Vec<serde_json::Value> = picked
        .iter()
        .map(|c| serde_json::to_value(OutputCell::new(c, 0.0)).unwrap())
        .collect();
    let misslist = dir.path().join("miss.json");
    fs::write(
        &misslist,
        serde_json::to_vec(&serde_json::json!({
            "schema": "bn.backfill.misslist/v1",
            "cells": cell_json,
            "overhead_sizes": [2],
        }))
        .unwrap(),
    )
    .unwrap();

    let out = dir.path().join("timing.json");
    tools::measure::run(&cells_args(config_path, out.clone(), misslist)).expect("cells run");

    let table: serde_json::Value = serde_json::from_slice(&fs::read(&out).unwrap()).unwrap();
    let got: Vec<String> = table["cells"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| {
            serde_json::from_value::<OutputCell>(c.clone())
                .unwrap()
                .canonical()
        })
        .collect();
    let mut want: Vec<String> = picked.iter().map(MeasureCell::canonical).collect();
    want.sort();
    let mut got_sorted = got.clone();
    got_sorted.sort();
    assert_eq!(got_sorted, want, "measured exactly the miss-list cells");
    let sizes: Vec<u64> = table["per_job_overhead"]
        .as_array()
        .unwrap()
        .iter()
        .map(|o| o["snapshot_size"].as_u64().unwrap())
        .collect();
    assert_eq!(
        sizes,
        vec![2],
        "measured exactly the requested overhead size"
    );
}

#[test]
fn cells_mode_rejects_an_unknown_coordinate() {
    let dir = tempfile::tempdir().unwrap();
    let (config_path, all) = tiny_cells_config(dir.path());
    let mut forged = serde_json::to_value(OutputCell::new(&all[0], 0.0)).unwrap();
    forged["bias_size"] = serde_json::json!(7);
    let misslist = dir.path().join("miss.json");
    fs::write(
        &misslist,
        serde_json::to_vec(&serde_json::json!({
            "schema": "bn.backfill.misslist/v1",
            "cells": [forged],
            "overhead_sizes": [2],
        }))
        .unwrap(),
    )
    .unwrap();

    let out = dir.path().join("timing.json");
    let err = tools::measure::run(&cells_args(config_path, out, misslist)).unwrap_err();
    assert!(
        err.to_string().contains("measurement set"),
        "expected an UnknownCell rejection, got: {err}"
    );
}
