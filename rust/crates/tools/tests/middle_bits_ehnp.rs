use std::time::Instant;

use curve_ops::Curve;
use hnp::ehnp::{build_ecdsa_ehnp_common_offset, build_ecdsa_ehnp_zero_offset, solve_ecdsa_ehnp};
use hnp::{Outcome, Reducer};
use lattice_ffi::FlatterReducer;
use rand::SeedableRng;
use rand_chacha::ChaCha20Rng;
use tools::synth::{synth_ecdsa_offset_bundle, synth_ecdsa_offset_common_bundle};

const CURVE: Curve = Curve::Secp256k1;

fn run_middle_trial<R: Reducer + ?Sized>(
    offset: u32,
    bias_size: u32,
    sig_count: usize,
    reducer: &R,
    rng: &mut ChaCha20Rng,
) -> (bool, f64) {
    let bundle = synth_ecdsa_offset_bundle(CURVE, offset, bias_size, sig_count, rng)
        .expect("synth_ecdsa_offset_bundle must produce a valid planted bundle");
    let inst = build_ecdsa_ehnp_zero_offset(CURVE, &bundle.samples, offset, bias_size)
        .expect("build_ecdsa_ehnp_zero_offset rejects only on invalid offset/size");
    let started = Instant::now();
    let out = solve_ecdsa_ehnp(&inst, reducer, CURVE, &bundle.pubkey)
        .expect("solve_ecdsa_ehnp surfaces reducer errors");
    let elapsed = started.elapsed().as_secs_f64();
    let recovered = matches!(out, Outcome::Success(ref k) if *k == bundle.private_key);
    (recovered, elapsed)
}

fn run_common_offset_trial<R: Reducer + ?Sized>(
    offset: u32,
    bias_size: u32,
    sig_count: usize,
    reducer: &R,
    rng: &mut ChaCha20Rng,
) -> bool {
    let bundle = synth_ecdsa_offset_common_bundle(CURVE, offset, bias_size, sig_count, rng)
        .expect("synth_ecdsa_offset_common_bundle must produce a valid planted bundle");
    let inst = build_ecdsa_ehnp_common_offset(CURVE, &bundle.samples, offset, bias_size)
        .expect("build_ecdsa_ehnp_common_offset rejects only on invalid offset/size");
    let out = solve_ecdsa_ehnp(&inst, reducer, CURVE, &bundle.pubkey)
        .expect("solve_ecdsa_ehnp surfaces reducer errors");
    matches!(out, Outcome::Success(ref k) if *k == bundle.private_key)
}

#[test]
fn middle_bits_smoke_test() {
    let mut rng = ChaCha20Rng::seed_from_u64(0xfea51b1e);
    let reducer = FlatterReducer { rhf: None };
    let (recovered, secs) = run_middle_trial(64, 128, 4, &reducer, &mut rng);
    assert!(
        recovered,
        "EHNP zero-middle smoke recovery failed at offset=64 size=128 m=4 — \
         basis construction or decoder is wrong (reduce_secs={secs:.4})"
    );
}

#[test]
fn middle_bits_smoke_test_asymmetric() {
    let mut rng = ChaCha20Rng::seed_from_u64(0xfea54a51);
    let reducer = FlatterReducer { rhf: None };
    let (recovered, secs) = run_middle_trial(80, 128, 4, &reducer, &mut rng);
    assert!(
        recovered,
        "EHNP zero-middle smoke recovery failed at offset=80 size=128 m=4 — \
         basis construction or decoder is wrong at an asymmetric corner \
         (w_low_shift=48, w_high_shift=80) (reduce_secs={secs:.4})"
    );
}

#[test]
fn common_offset_smoke_test() {
    let mut rng = ChaCha20Rng::seed_from_u64(0xc0ffee01);
    let reducer = FlatterReducer { rhf: None };
    assert!(
        run_common_offset_trial(64, 128, 5, &reducer, &mut rng),
        "common-offset EHNP smoke recovery failed at offset=64 size=128 (5 sigs → 4 diffs) — \
         the subtraction preprocessing or the shared EHNP core is wrong"
    );
}

#[test]
fn common_offset_smoke_test_asymmetric() {
    let mut rng = ChaCha20Rng::seed_from_u64(0xc0ffee02);
    let reducer = FlatterReducer { rhf: None };
    assert!(
        run_common_offset_trial(80, 128, 5, &reducer, &mut rng),
        "common-offset EHNP smoke recovery failed at offset=80 size=128 (5 sigs → 4 diffs) — \
         basis or decoder wrong at an asymmetric corner"
    );
}
