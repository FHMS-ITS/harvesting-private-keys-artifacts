use curve_ops::{AffinePoint, Algo, Curve, CurveError};
use hnp::{BiasPosition, BiasType, NonceBias};
use num_bigint::BigUint;
use rand::SeedableRng;
use rand_chacha::ChaCha20Rng;
use serde_json::Value;
use tools::synth::{synth_ecdsa_bundle, synth_schnorr_bundle};

const CORPUS: &str = include_str!("../../../parity-corpus/corpus.jsonl");

fn hexu(s: &str) -> BigUint {
    let bytes: Vec<u8> = (0..s.len())
        .step_by(2)
        .map(|j| u8::from_str_radix(&s[j..j + 2], 16).unwrap())
        .collect();
    BigUint::from_bytes_be(&bytes)
}

#[test]
fn ecdsa_round_trip_secp256k1() {
    let curve = Curve::Secp256k1;
    let n = curve.order();
    let bias = NonceBias {
        size: 200,
        position: BiasPosition::Prefix,
        bias_type: BiasType::Zero,
    };
    let mut rng = ChaCha20Rng::seed_from_u64(0);
    let bundle = synth_ecdsa_bundle(curve, &bias, 4, &mut rng).unwrap();

    for (sample, planted_k) in bundle.samples.iter().zip(&bundle.nonces) {
        let k = curve
            .recover_nonce(
                Algo::Ecdsa,
                &sample.r,
                &sample.s,
                &sample.h,
                &bundle.private_key,
            )
            .unwrap();
        assert_eq!(
            &k, planted_k,
            "recovered nonce must equal the planted nonce"
        );
        let rx = match curve.scalar_mul_generator(&k) {
            AffinePoint::Affine { x, .. } => x % &n,
            AffinePoint::Infinity => panic!("k·G is infinity"),
        };
        assert_eq!(rx, sample.r, "(k·G).x mod n must reproduce the stored r");
    }
}

#[test]
fn ecdsa_round_trip_all_curves() {
    let bias = NonceBias {
        size: 64,
        position: BiasPosition::Prefix,
        bias_type: BiasType::Zero,
    };
    for curve in Curve::ALL {
        let n = curve.order();
        let mut rng = ChaCha20Rng::seed_from_u64(2);
        let bundle = synth_ecdsa_bundle(curve, &bias, 4, &mut rng).unwrap();
        for (sample, planted_k) in bundle.samples.iter().zip(&bundle.nonces) {
            let k = curve
                .recover_nonce(
                    Algo::Ecdsa,
                    &sample.r,
                    &sample.s,
                    &sample.h,
                    &bundle.private_key,
                )
                .unwrap();
            assert_eq!(
                &k, planted_k,
                "{curve:?}: recovered nonce must equal planted"
            );
            let rx = match curve.scalar_mul_generator(&k) {
                AffinePoint::Affine { x, .. } => x % &n,
                AffinePoint::Infinity => panic!("{curve:?}: k·G is infinity"),
            };
            assert_eq!(rx, sample.r, "{curve:?}: (k·G).x mod n must reproduce r");
        }
    }
}

fn reconstruct_r(curve: Curve, r: &BigUint, expected: &AffinePoint) -> AffinePoint {
    let parity_prefix = match expected {
        AffinePoint::Affine { y, .. } => {
            if y % 2u32 == BigUint::ZERO {
                0x02u8
            } else {
                0x03u8
            }
        }
        AffinePoint::Infinity => panic!("expected R is infinity"),
    };
    let mut enc = vec![parity_prefix];
    enc.extend_from_slice(&curve.encode_field_be(r));
    curve.sec1_decompress(&enc).unwrap()
}

#[test]
fn schnorr_round_trip_secp256k1() {
    let curve = Curve::Secp256k1;
    let bias = NonceBias {
        size: 200,
        position: BiasPosition::Prefix,
        bias_type: BiasType::Zero,
    };
    let mut rng = ChaCha20Rng::seed_from_u64(0);
    let bundle = synth_schnorr_bundle(curve, &bias, 4, true, &mut rng).unwrap();

    for (sample, planted_k) in bundle.samples.iter().zip(&bundle.nonces) {
        let k = curve
            .recover_nonce(
                Algo::Schnorr,
                &sample.r,
                &sample.s,
                &sample.h,
                &bundle.private_key,
            )
            .unwrap();
        assert_eq!(
            &k, planted_k,
            "recovered nonce must equal the planted nonce"
        );
        let kg = curve.scalar_mul_generator(&k);
        let r_point = reconstruct_r(curve, &sample.r, &kg);
        assert_eq!(
            kg, r_point,
            "k·G must equal the full point R reconstructed from r"
        );
    }
}

#[test]
fn schnorr_forces_even_y_internally() {
    let curve = Curve::Secp256k1;
    let n = curve.order();
    let bias = NonceBias {
        size: 200,
        position: BiasPosition::Prefix,
        bias_type: BiasType::Zero,
    };
    let mut rng = ChaCha20Rng::seed_from_u64(0);
    let bundle = synth_schnorr_bundle(curve, &bias, 4, true, &mut rng).unwrap();

    let d_even = &bundle.private_key;
    let d_raw = &n - d_even;
    assert_ne!(&d_raw, d_even, "the two branches must genuinely differ");

    for sample in &bundle.samples {
        let from_even = curve
            .recover_nonce(Algo::Schnorr, &sample.r, &sample.s, &sample.h, d_even)
            .unwrap();
        let from_raw = curve
            .recover_nonce(Algo::Schnorr, &sample.r, &sample.s, &sample.h, &d_raw)
            .unwrap();
        assert_eq!(
            from_even, from_raw,
            "recover_nonce must force even-Y, so the raw odd-Y key yields the same k",
        );
    }
}

#[test]
fn parity_corpus_consistency() {
    let mut ecdsa = 0usize;
    let mut schnorr = 0usize;
    for line in CORPUS.lines().filter(|l| !l.trim().is_empty()) {
        let e: Value = serde_json::from_str(line).unwrap();
        let curve = Curve::from_canonical_name(e["curve"].as_str().unwrap())
            .unwrap_or_else(|| panic!("unknown curve {}", e["curve"]));
        let n = curve.order();
        let d = hexu(e["expected_recovered_key"].as_str().unwrap());
        let algo = Algo::from_canonical_name(&e["algo"].as_str().unwrap().to_lowercase())
            .unwrap_or_else(|| panic!("unknown algo {}", e["algo"]));
        let sigs = e["sigs"].as_array().unwrap();
        for sig in sigs {
            let h = hexu(sig["h"].as_str().unwrap());
            let r = hexu(sig["r"].as_str().unwrap());
            let s = hexu(sig["s"].as_str().unwrap());
            let k = curve.recover_nonce(algo, &r, &s, &h, &d).unwrap();
            let kg = curve.scalar_mul_generator(&k);
            match algo {
                Algo::Ecdsa => {
                    let rx = match &kg {
                        AffinePoint::Affine { x, .. } => x % &n,
                        AffinePoint::Infinity => panic!("k·G is infinity"),
                    };
                    assert_eq!(
                        rx, r,
                        "ECDSA {}: (k·G).x mod n must reproduce r",
                        e["curve"]
                    );
                    ecdsa += 1;
                }
                Algo::Schnorr => {
                    let r_point = reconstruct_r(curve, &r, &kg);
                    assert_eq!(
                        kg, r_point,
                        "Schnorr: k·G must equal R reconstructed from r"
                    );
                    schnorr += 1;
                }
            }
        }
    }
    assert!(
        ecdsa > 0 && schnorr > 0,
        "corpus must cover both algos, got ecdsa={ecdsa} schnorr={schnorr}"
    );
}

#[test]
fn non_invertible_s_is_rejected() {
    let curve = Curve::Secp256k1;
    let n = curve.order();
    let d = BigUint::from(12345u32);
    let r = BigUint::from(7u32);
    let h = BigUint::from(99u32);
    for bad_s in [BigUint::ZERO, n.clone()] {
        assert_eq!(
            curve.recover_nonce(Algo::Ecdsa, &r, &bad_s, &h, &d),
            Err(CurveError::NonInvertible),
            "s ≡ 0 (mod n) must be NonInvertible (ECDSA)",
        );
        assert_eq!(
            curve.recover_nonce(Algo::Schnorr, &r, &bad_s, &h, &d),
            Err(CurveError::NonInvertible),
            "s ≡ 0 (mod n) must be NonInvertible (Schnorr)",
        );
    }
}

#[test]
fn out_of_range_scalars_are_rejected() {
    let curve = Curve::Secp256k1;
    let n = curve.order();
    let good = BigUint::from(5u32);
    let h = BigUint::from(99u32);

    for bad_d in [BigUint::ZERO, n.clone()] {
        assert_eq!(
            curve.recover_nonce(Algo::Ecdsa, &good, &good, &h, &bad_d),
            Err(CurveError::ScalarOutOfRange),
            "privkey ∉ [1, n) must be ScalarOutOfRange (ECDSA)",
        );
        assert_eq!(
            curve.recover_nonce(Algo::Schnorr, &good, &good, &h, &bad_d),
            Err(CurveError::ScalarOutOfRange),
            "privkey ∉ [1, n) must be ScalarOutOfRange (Schnorr)",
        );
    }

    for bad_r in [BigUint::ZERO, n.clone()] {
        assert_eq!(
            curve.recover_nonce(Algo::Ecdsa, &bad_r, &good, &h, &good),
            Err(CurveError::ScalarOutOfRange),
            "ECDSA r ∉ [1, n) must be ScalarOutOfRange",
        );
    }
}

#[test]
fn schnorr_does_not_range_check_r_against_n() {
    let curve = Curve::Secp256k1;
    let n = curve.order();
    let d = BigUint::from(7u32);
    let h = BigUint::from(42u32);
    let out = curve.recover_nonce(Algo::Schnorr, &n, &BigUint::from(3u32), &h, &d);
    assert!(
        !matches!(out, Err(CurveError::ScalarOutOfRange)),
        "Schnorr must not reject r ≥ n as out of range, got {out:?}",
    );
}

#[test]
fn even_y_infinity_path_is_unreachable_for_valid_key() {
    let curve = Curve::Secp256k1;
    let d = BigUint::from(1u32);
    let r = BigUint::from(2u32);
    let s = BigUint::from(3u32);
    let h = BigUint::from(4u32);
    let k = curve.recover_nonce(Algo::Schnorr, &r, &s, &h, &d);
    assert!(
        k.is_ok(),
        "valid key d=1 must recover without hitting the Infinity arm, got {k:?}"
    );
}
