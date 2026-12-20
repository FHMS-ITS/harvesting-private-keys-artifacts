use curve_ops::eddsa::EddsaCurve;
use curve_ops::Curve;
use hnp::ehnp::{
    build_ecdsa_ehnp_common_offset, build_ecdsa_ehnp_zero_offset, build_eddsa_ehnp_common_offset,
    build_eddsa_ehnp_zero_offset, build_schnorr_ehnp_common_offset, build_schnorr_ehnp_zero_offset,
    solve_ecdsa_ehnp, solve_eddsa_ehnp, solve_schnorr_ehnp,
};
use hnp::{
    build_ecdsa_hnp, build_eddsa_hnp, build_schnorr_hnp, centering_for, solve_ecdsa, solve_eddsa,
    solve_schnorr, BiasPosition, BiasType, HnpOptions, NonceBias, Outcome,
};
use lattice_ffi::FlatterReducer;
use rand::SeedableRng;
use rand_chacha::ChaCha20Rng;
use tools::synth::{
    synth_ecdsa_bundle, synth_ecdsa_offset_bundle, synth_ecdsa_offset_common_bundle,
    synth_eddsa_bundle, synth_eddsa_offset_bundle, synth_eddsa_offset_common_bundle,
    synth_schnorr_bundle, synth_schnorr_offset_bundle, synth_schnorr_offset_common_bundle,
};

fn standard_recovers(
    curve: Curve,
    schnorr: bool,
    bias_type: BiasType,
    position: BiasPosition,
    rng: &mut ChaCha20Rng,
) -> bool {
    let nbits = curve.order().bits() as u32;
    let bias = NonceBias {
        size: nbits - 48,
        position,
        bias_type,
    };
    let normalized = schnorr && bias_type == BiasType::Zero;
    let count = if bias_type == BiasType::Common {
        11
    } else {
        10
    };
    let opts = HnpOptions {
        centering: centering_for(bias_type, position, normalized),
        eliminate_alpha: true,
    };
    let reducer = FlatterReducer { rhf: None };
    if schnorr {
        let b = synth_schnorr_bundle(curve, &bias, count, normalized, rng).unwrap();
        let inst = build_schnorr_hnp(curve, &b.samples, &b.pubkey_x, &bias, opts).unwrap();
        matches!(solve_schnorr(&inst, &reducer, curve, &b.pubkey_x).unwrap(),
            Outcome::Success(k) if k == b.private_key)
    } else {
        let b = synth_ecdsa_bundle(curve, &bias, count, rng).unwrap();
        let inst = build_ecdsa_hnp(curve, &b.samples, &bias, opts).unwrap();
        matches!(solve_ecdsa(&inst, &reducer, curve, &b.pubkey).unwrap(),
            Outcome::Success(k) if k == b.private_key)
    }
}

fn offset_recovers(curve: Curve, schnorr: bool, common: bool, rng: &mut ChaCha20Rng) -> bool {
    let nbits = curve.order().bits() as u32;
    let offset = 48u32;
    let bias_size = nbits - 96;
    let reducer = FlatterReducer { rhf: None };
    match (schnorr, common) {
        (false, false) => {
            let b = synth_ecdsa_offset_bundle(curve, offset, bias_size, 4, rng).unwrap();
            let inst = build_ecdsa_ehnp_zero_offset(curve, &b.samples, offset, bias_size).unwrap();
            matches!(solve_ecdsa_ehnp(&inst, &reducer, curve, &b.pubkey).unwrap(),
                Outcome::Success(k) if k == b.private_key)
        }
        (false, true) => {
            let b = synth_ecdsa_offset_common_bundle(curve, offset, bias_size, 5, rng).unwrap();
            let inst =
                build_ecdsa_ehnp_common_offset(curve, &b.samples, offset, bias_size).unwrap();
            matches!(solve_ecdsa_ehnp(&inst, &reducer, curve, &b.pubkey).unwrap(),
                Outcome::Success(k) if k == b.private_key)
        }
        (true, false) => {
            let b = synth_schnorr_offset_bundle(curve, offset, bias_size, 4, rng).unwrap();
            let inst =
                build_schnorr_ehnp_zero_offset(curve, &b.samples, &b.pubkey_x, offset, bias_size)
                    .unwrap();
            matches!(solve_schnorr_ehnp(&inst, &reducer, curve, &b.pubkey_x).unwrap(),
                Outcome::Success(k) if k == b.private_key)
        }
        (true, true) => {
            let b = synth_schnorr_offset_common_bundle(curve, offset, bias_size, 5, rng).unwrap();
            let inst =
                build_schnorr_ehnp_common_offset(curve, &b.samples, &b.pubkey_x, offset, bias_size)
                    .unwrap();
            matches!(solve_schnorr_ehnp(&inst, &reducer, curve, &b.pubkey_x).unwrap(),
                Outcome::Success(k) if k == b.private_key)
        }
    }
}

fn eddsa_standard_recovers(
    curve: EddsaCurve,
    bias_type: BiasType,
    position: BiasPosition,
    rng: &mut ChaCha20Rng,
) -> bool {
    let nbits = curve.order().bits() as u32;
    let bias = NonceBias {
        size: nbits - 48,
        position,
        bias_type,
    };
    let count = if bias_type == BiasType::Common {
        11
    } else {
        10
    };
    let opts = HnpOptions {
        centering: centering_for(bias_type, position, false),
        eliminate_alpha: true,
    };
    let reducer = FlatterReducer { rhf: None };
    let b = synth_eddsa_bundle(curve, &bias, count, rng).unwrap();
    let inst = build_eddsa_hnp(curve, &b.samples, &bias, opts).unwrap();
    matches!(solve_eddsa(&inst, &reducer, curve, &b.pubkey_enc).unwrap(),
        Outcome::Success(k) if k == b.secret_scalar)
}

fn eddsa_offset_recovers(curve: EddsaCurve, common: bool, rng: &mut ChaCha20Rng) -> bool {
    let nbits = curve.order().bits() as u32;
    let offset = 48u32;
    let bias_size = nbits - 96;
    let reducer = FlatterReducer { rhf: None };
    if common {
        let b = synth_eddsa_offset_common_bundle(curve, offset, bias_size, 5, rng).unwrap();
        let inst = build_eddsa_ehnp_common_offset(curve, &b.samples, offset, bias_size).unwrap();
        matches!(solve_eddsa_ehnp(&inst, &reducer, curve, &b.pubkey_enc).unwrap(),
            Outcome::Success(k) if k == b.secret_scalar)
    } else {
        let b = synth_eddsa_offset_bundle(curve, offset, bias_size, 4, rng).unwrap();
        let inst = build_eddsa_ehnp_zero_offset(curve, &b.samples, offset, bias_size).unwrap();
        matches!(solve_eddsa_ehnp(&inst, &reducer, curve, &b.pubkey_enc).unwrap(),
            Outcome::Success(k) if k == b.secret_scalar)
    }
}

#[test]
fn lattice_matrix_recovers_every_cell() {
    let standard = [
        ("zero-prefix", BiasType::Zero, BiasPosition::Prefix),
        ("zero-suffix", BiasType::Zero, BiasPosition::Suffix),
        ("common-prefix", BiasType::Common, BiasPosition::Prefix),
        ("common-suffix", BiasType::Common, BiasPosition::Suffix),
    ];
    let offset = [("zero-offset", false), ("common-offset", true)];

    let mut failures = Vec::new();
    let mut seed = 0u64;
    for &curve in Curve::ALL.iter() {
        for &schnorr in &[false, true] {
            let algo = if schnorr { "schnorr" } else { "ecdsa" };
            for &(label, bias_type, position) in &standard {
                let mut rng = ChaCha20Rng::seed_from_u64(seed);
                seed += 1;
                if !standard_recovers(curve, schnorr, bias_type, position, &mut rng) {
                    failures.push(format!("{curve:?} {algo} {label}"));
                }
            }
            for &(label, common) in &offset {
                let mut rng = ChaCha20Rng::seed_from_u64(seed);
                seed += 1;
                if !offset_recovers(curve, schnorr, common, &mut rng) {
                    failures.push(format!("{curve:?} {algo} {label}"));
                }
            }
        }
    }
    for &curve in EddsaCurve::ALL.iter() {
        for &(label, bias_type, position) in &standard {
            let mut rng = ChaCha20Rng::seed_from_u64(seed);
            seed += 1;
            if !eddsa_standard_recovers(curve, bias_type, position, &mut rng) {
                failures.push(format!("{} eddsa {label}", curve.canonical_name()));
            }
        }
        for &(label, common) in &offset {
            let mut rng = ChaCha20Rng::seed_from_u64(seed);
            seed += 1;
            if !eddsa_offset_recovers(curve, common, &mut rng) {
                failures.push(format!("{} eddsa {label}", curve.canonical_name()));
            }
        }
    }

    assert!(
        failures.is_empty(),
        "{} of 96 lattice cells failed to recover:\n  {}",
        failures.len(),
        failures.join("\n  "),
    );
}
