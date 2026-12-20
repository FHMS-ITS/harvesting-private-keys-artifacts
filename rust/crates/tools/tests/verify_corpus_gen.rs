use std::collections::{BTreeSet, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use serde_json::Value;
use tempfile::TempDir;

use tools::verify_corpus::{self, cli::VerifyCorpusGenArgs};

fn shared_corpus() -> &'static Path {
    static CELL: OnceLock<(TempDir, PathBuf)> = OnceLock::new();
    let (_dir, path) = CELL.get_or_init(|| {
        let dir = TempDir::new().unwrap();
        let path = dir.path().to_path_buf();
        let args = VerifyCorpusGenArgs {
            out: path.clone(),
            seed: 0,
        };
        verify_corpus::run(&args).expect("verify-corpus-gen run");
        (dir, path)
    });
    path
}

fn run_into_tempdir(seed: u64) -> TempDir {
    let dir = TempDir::new().unwrap();
    let args = VerifyCorpusGenArgs {
        out: dir.path().to_path_buf(),
        seed,
    };
    verify_corpus::run(&args).expect("verify-corpus-gen run");
    dir
}

fn read_jsonl(path: &Path) -> Vec<Value> {
    let raw = fs::read_to_string(path).unwrap_or_else(|e| panic!("read {}: {e}", path.display()));
    raw.lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| serde_json::from_str(l).unwrap_or_else(|e| panic!("parse line: {e}: {l}")))
        .collect()
}

fn b64_decode(s: &str) -> Vec<u8> {
    STANDARD.decode(s).expect("base64 decode")
}

#[test]
fn writes_one_jsonl_file_per_scenario() {
    let dir = shared_corpus();
    for name in [
        "success",
        "failure",
        "dup_r",
        "backfill",
        "threshold_cross",
        "k_equal_d",
        "nonce_is_hash",
        "offset",
    ] {
        let path = dir.join(format!("{name}.jsonl"));
        assert!(path.exists(), "{name}.jsonl missing");
        let cases = read_jsonl(&path);
        assert!(!cases.is_empty(), "{name}.jsonl is empty");
    }
}

#[test]
fn every_emitted_case_has_a_unique_id() {
    let dir = shared_corpus();
    let mut ids = HashSet::new();
    for name in [
        "success",
        "failure",
        "dup_r",
        "backfill",
        "threshold_cross",
        "k_equal_d",
        "nonce_is_hash",
        "offset",
    ] {
        for case in read_jsonl(&dir.join(format!("{name}.jsonl"))) {
            let id = case["id"].as_str().expect("id is a string").to_string();
            assert!(ids.insert(id.clone()), "duplicate id {id}");
        }
    }
}

#[test]
fn every_case_carries_an_origin_synthesised_and_a_submission_path() {
    let dir = shared_corpus();
    for name in [
        "success",
        "failure",
        "dup_r",
        "backfill",
        "threshold_cross",
        "k_equal_d",
        "nonce_is_hash",
        "offset",
    ] {
        for case in read_jsonl(&dir.join(format!("{name}.jsonl"))) {
            assert_eq!(case["origin"].as_str(), Some("ORIGIN_SYNTHESISED"));
            let path = case["submissionPath"].as_str().unwrap();
            assert!(
                path == "SUBMISSION_PATH_GRPC" || path == "SUBMISSION_PATH_BACKFILL",
                "unexpected submission path: {path}"
            );
        }
    }
}

#[test]
fn success_cases_enumerate_the_envelope() {
    let dir = shared_corpus();
    let cases = read_jsonl(&dir.join("success.jsonl"));
    assert_eq!(cases.len(), 80, "envelope count mismatch");

    let mut combos = BTreeSet::new();
    for case in &cases {
        let bundle = &case["bundle"];
        let curve = bundle["curve"].as_str().unwrap().to_string();
        let algo = bundle["algo"].as_str().unwrap().to_string();
        let bias = case["tags"]["bias_class"].as_str().unwrap().to_string();
        combos.insert((curve, algo, bias));
    }
    assert!(combos.contains(&(
        "CURVE_SECP256K1".into(),
        "ALGO_SCHNORR".into(),
        "zero-prefix".into()
    )));
    assert!(combos.contains(&(
        "CURVE_BRAINPOOLP512R1".into(),
        "ALGO_ECDSA".into(),
        "common-suffix".into()
    )));
    assert!(combos.contains(&(
        "CURVE_EDWARDS25519".into(),
        "ALGO_EDDSA".into(),
        "zero-prefix".into()
    )));
    assert!(combos.contains(&(
        "CURVE_EDWARDS448".into(),
        "ALGO_EDDSA".into(),
        "common-suffix".into()
    )));
}

#[test]
fn success_case_terminal_state_is_broken_hnp_with_a_non_empty_recovered_key() {
    let dir = shared_corpus();
    for case in read_jsonl(&dir.join("success.jsonl")) {
        assert_eq!(
            case["expected"]["terminalState"].as_str(),
            Some("KEY_STATE_BROKEN_HNP")
        );
        let recovered = b64_decode(case["expected"]["recoveredPrivateKey"].as_str().unwrap());
        assert!(
            !recovered.is_empty(),
            "recovered key empty for {}",
            case["id"]
        );
    }
}

#[test]
fn offset_cases_recover_to_broken_hnp_with_a_non_empty_recovered_key() {
    let dir = shared_corpus();
    let cases = read_jsonl(&dir.join("offset.jsonl"));
    assert_eq!(
        cases.len(),
        8,
        "offset scenario: (ECDSA + Schnorr + EdDSA×2) x {{zero, common}}"
    );
    let mut combos = BTreeSet::new();
    let mut eddsa_curves = BTreeSet::new();
    for case in &cases {
        assert_eq!(case["tags"]["scenario"].as_str(), Some("offset"));
        let algo = case["bundle"]["algo"].as_str().unwrap().to_string();
        let want_offset = if algo == "ALGO_EDDSA" { "48" } else { "64" };
        assert_eq!(case["tags"]["bias_offset"].as_str(), Some(want_offset));
        assert_eq!(
            case["expected"]["terminalState"].as_str(),
            Some("KEY_STATE_BROKEN_HNP")
        );
        let recovered = b64_decode(case["expected"]["recoveredPrivateKey"].as_str().unwrap());
        assert!(
            !recovered.is_empty(),
            "recovered key empty for {}",
            case["id"]
        );
        let class = case["tags"]["bias_class"].as_str().unwrap().to_string();
        if algo == "ALGO_EDDSA" {
            eddsa_curves.insert(case["bundle"]["curve"].as_str().unwrap().to_string());
        }
        combos.insert((algo, class));
    }
    assert_eq!(
        combos,
        BTreeSet::from([
            ("ALGO_ECDSA".to_string(), "zero-offset".to_string()),
            ("ALGO_ECDSA".to_string(), "common-offset".to_string()),
            ("ALGO_SCHNORR".to_string(), "zero-offset".to_string()),
            ("ALGO_SCHNORR".to_string(), "common-offset".to_string()),
            ("ALGO_EDDSA".to_string(), "zero-offset".to_string()),
            ("ALGO_EDDSA".to_string(), "common-offset".to_string()),
        ]),
        "offset scenario covers ECDSA + Schnorr + EdDSA x zero + common"
    );
    assert_eq!(
        eddsa_curves,
        BTreeSet::from([
            "CURVE_EDWARDS25519".to_string(),
            "CURVE_EDWARDS448".to_string(),
        ]),
        "both EdDSA curves carry offset cells"
    );
}

#[test]
fn failure_case_terminal_state_is_active_and_recovered_key_is_empty() {
    let dir = shared_corpus();
    for case in read_jsonl(&dir.join("failure.jsonl")) {
        assert_eq!(
            case["expected"]["terminalState"].as_str(),
            Some("KEY_STATE_ACTIVE")
        );
        let recovered = b64_decode(case["expected"]["recoveredPrivateKey"].as_str().unwrap());
        assert!(recovered.is_empty(), "recovered key set for {}", case["id"]);
    }
}

#[test]
fn dup_r_case_has_two_signatures_sharing_r() {
    let dir = shared_corpus();
    let cases = read_jsonl(&dir.join("dup_r.jsonl"));
    assert!(!cases.is_empty());
    let mut algos = BTreeSet::new();
    for case in cases {
        let sigs = case["bundle"]["signatures"].as_array().unwrap();
        assert_eq!(sigs.len(), 2, "{} should have 2 signatures", case["id"]);
        assert_eq!(
            sigs[0]["r"], sigs[1]["r"],
            "r should match for {}",
            case["id"]
        );
        assert_ne!(
            sigs[0]["s"], sigs[1]["s"],
            "s should differ for {}",
            case["id"]
        );
        assert_eq!(
            case["expected"]["terminalState"].as_str(),
            Some("KEY_STATE_BROKEN_DUPNONCE")
        );
        let algo = case["bundle"]["algo"].as_str().unwrap().to_string();
        assert!(
            algo == "ALGO_ECDSA" || algo == "ALGO_EDDSA",
            "unexpected algo {algo} in dup_r"
        );
        algos.insert(algo);
    }
    assert!(algos.contains("ALGO_ECDSA") && algos.contains("ALGO_EDDSA"));
}

#[test]
fn k_equal_d_case_has_one_signature_and_recovers_the_key() {
    let dir = shared_corpus();
    let cases = read_jsonl(&dir.join("k_equal_d.jsonl"));
    assert!(!cases.is_empty());
    let mut algos = BTreeSet::new();
    for case in cases {
        let sigs = case["bundle"]["signatures"].as_array().unwrap();
        assert_eq!(
            sigs.len(),
            1,
            "{} should have 1 signature (k==d)",
            case["id"]
        );
        assert_eq!(
            case["expected"]["terminalState"].as_str(),
            Some("KEY_STATE_BROKEN_KEQUALD")
        );
        assert!(
            case["expected"]["recoveredPrivateKey"].as_str().is_some(),
            "{} must carry the recovered key",
            case["id"]
        );
        let algo = case["bundle"]["algo"].as_str().unwrap().to_string();
        assert!(
            algo == "ALGO_ECDSA" || algo == "ALGO_EDDSA",
            "unexpected algo {algo} in k_equal_d"
        );
        if algo == "ALGO_EDDSA" {
            assert_eq!(
                sigs[0]["r"], case["bundle"]["pubkey"],
                "{} EdDSA k==d: R_enc must equal the pubkey A_enc",
                case["id"]
            );
        }
        algos.insert(algo);
    }
    assert!(algos.contains("ALGO_ECDSA") && algos.contains("ALGO_EDDSA"));
}

#[test]
fn nonce_is_hash_case_has_one_signature_and_recovers_the_key() {
    let dir = shared_corpus();
    let cases = read_jsonl(&dir.join("nonce_is_hash.jsonl"));
    assert!(!cases.is_empty());
    let mut algos = BTreeSet::new();
    for case in cases {
        let sigs = case["bundle"]["signatures"].as_array().unwrap();
        assert_eq!(
            sigs.len(),
            1,
            "{} should have 1 signature (k==h)",
            case["id"]
        );
        assert_eq!(
            case["expected"]["terminalState"].as_str(),
            Some("KEY_STATE_BROKEN_NONCE_IS_HASH")
        );
        assert!(
            case["expected"]["recoveredPrivateKey"].as_str().is_some(),
            "{} must carry the recovered key",
            case["id"]
        );
        let algo = case["bundle"]["algo"].as_str().unwrap().to_string();
        assert!(
            algo == "ALGO_ECDSA" || algo == "ALGO_EDDSA",
            "unexpected algo {algo} in nonce_is_hash"
        );
        if algo == "ALGO_EDDSA" {
            assert!(
                sigs[0]["eddsaNonceHash"].as_str().is_some(),
                "{} EdDSA k==h: must carry eddsa_nonce_hash",
                case["id"]
            );
        }
        algos.insert(algo);
    }
    assert!(algos.contains("ALGO_ECDSA") && algos.contains("ALGO_EDDSA"));
}

#[test]
fn backfill_case_uses_backfill_submission_path() {
    let dir = shared_corpus();
    let cases = read_jsonl(&dir.join("backfill.jsonl"));
    assert_eq!(cases.len(), 1);
    assert_eq!(
        cases[0]["submissionPath"].as_str(),
        Some("SUBMISSION_PATH_BACKFILL")
    );
    assert_eq!(
        cases[0]["expected"]["terminalState"].as_str(),
        Some("KEY_STATE_BROKEN_HNP")
    );
}

#[test]
fn threshold_cross_case_carries_the_high_signature_count() {
    let dir = shared_corpus();
    let cases = read_jsonl(&dir.join("threshold_cross.jsonl"));
    assert!(!cases.is_empty());
    for case in cases {
        let sig_count_tag = case["tags"]["signature_count"].as_str().unwrap();
        let sig_count: usize = sig_count_tag.parse().unwrap();
        let actual_sigs = case["bundle"]["signatures"].as_array().unwrap().len();
        assert_eq!(
            actual_sigs, sig_count,
            "{} signature count mismatch",
            case["id"]
        );
    }
}

#[test]
fn output_is_deterministic_for_a_fixed_seed() {
    let a = run_into_tempdir(0);
    let b = run_into_tempdir(0);
    for name in [
        "success",
        "failure",
        "dup_r",
        "backfill",
        "threshold_cross",
        "k_equal_d",
        "nonce_is_hash",
        "offset",
    ] {
        let p_a = a.path().join(format!("{name}.jsonl"));
        let p_b = b.path().join(format!("{name}.jsonl"));
        assert_eq!(
            fs::read_to_string(&p_a).unwrap(),
            fs::read_to_string(&p_b).unwrap(),
            "{name}.jsonl drifts between runs at the same seed"
        );
    }
}

#[test]
fn signatures_are_at_curve_scalar_width() {
    let dir = shared_corpus();
    for case in read_jsonl(&dir.join("success.jsonl")) {
        let curve = case["bundle"]["curve"].as_str().unwrap();
        let expected_width = match curve {
            "CURVE_SECP256K1" | "CURVE_SECP256R1" | "CURVE_BRAINPOOLP256R1" => 32,
            "CURVE_SECP384R1" | "CURVE_BRAINPOOLP384R1" => 48,
            "CURVE_BRAINPOOLP512R1" => 64,
            "CURVE_SECP521R1" => 66,
            "CURVE_EDWARDS25519" => 32,
            "CURVE_EDWARDS448" => 57,
            other => panic!("unexpected curve in corpus: {other}"),
        };
        for sig in case["bundle"]["signatures"].as_array().unwrap() {
            assert_eq!(b64_decode(sig["r"].as_str().unwrap()).len(), expected_width);
            assert_eq!(b64_decode(sig["s"].as_str().unwrap()).len(), expected_width);
            assert_eq!(
                b64_decode(sig["msgHash"].as_str().unwrap()).len(),
                expected_width
            );
        }
    }
}
