use curve_ops::Curve;
use hnp::ehnp::{
    build_ecdsa_ehnp_common_offset, build_ecdsa_ehnp_zero_offset, build_schnorr_ehnp_common_offset,
    build_schnorr_ehnp_zero_offset, solve_ecdsa_ehnp, solve_schnorr_ehnp,
};
use hnp::{
    build_ecdsa_hnp, build_schnorr_hnp, centering_for, solve_ecdsa, solve_schnorr, BiasPosition,
    BiasType, HnpOptions, NonceBias, Outcome,
};
use rand::{Rng, SeedableRng};
use rand_chacha::ChaCha20Rng;

use crate::cellargs::{Algo, CellConfig};
use crate::cellspec::CellSpec;
use crate::error::TuneError;
use crate::synth::{
    apply_normalization, synth_ecdsa_bundle, synth_ecdsa_offset_bundle,
    synth_ecdsa_offset_common_bundle, synth_ecdsa_unbiased_bundle, synth_schnorr_bundle,
    synth_schnorr_offset_bundle, synth_schnorr_offset_common_bundle, synth_schnorr_unbiased_bundle,
};
use crate::timing::TimingReducer;

pub(crate) fn count_floor(bias_type: BiasType) -> u32 {
    match bias_type {
        BiasType::Zero => 2,
        BiasType::Common => 3,
    }
}

fn count_search_start(curve: Curve, bias_type: BiasType, bias_size: u32) -> u32 {
    let nbits = curve.order().bits() as u32;
    count_floor(bias_type).max(nbits.div_ceil(bias_size))
}

pub fn min_signature_count(
    config: &CellConfig,
    bias_size: u32,
    normalized: bool,
    seed: u64,
) -> Result<Option<u32>, TuneError> {
    search_count(config.curve, config.bias_type, bias_size, |count| {
        let (meets, _ran) = trials_at_count(config, bias_size, normalized, count, seed)?;
        Ok(meets)
    })
}

fn search_count<F>(
    curve: Curve,
    bias_type: BiasType,
    bias_size: u32,
    mut judge: F,
) -> Result<Option<u32>, TuneError>
where
    F: FnMut(u32) -> Result<bool, TuneError>,
{
    let nbits = curve.order().bits() as u32;
    let mut count = count_search_start(curve, bias_type, bias_size);
    while count <= nbits {
        if judge(count)? {
            return Ok(Some(count));
        }
        count += 1;
    }
    Ok(None)
}

fn trials_at_count(
    config: &CellConfig,
    bias_size: u32,
    normalized: bool,
    count: u32,
    seed: u64,
) -> Result<(bool, usize), TuneError> {
    let slack = config.trials - config.success_threshold;
    let mut failures = 0u32;
    let mut successes = 0u32;
    let mut ran = 0usize;
    for trial in 0..config.trials {
        if failures > slack {
            break;
        }
        let trial_seed = seed
            ^ (count as u64).wrapping_mul(0x9E37_79B9_7F4A_7C15)
            ^ (trial as u64).wrapping_mul(0xD1B5_4A32_D192_ED03);
        let mut rng = ChaCha20Rng::seed_from_u64(trial_seed);
        let reducer = config.reduction.to_reducer();
        if run_trial(
            config,
            count,
            bias_size,
            normalized,
            reducer.as_ref(),
            &mut rng,
        )? {
            successes += 1;
        } else {
            failures += 1;
        }
        ran += 1;
    }

    let meets = successes >= config.success_threshold;
    Ok((meets, ran))
}

fn run_trial(
    config: &CellConfig,
    signature_count: u32,
    bias_size: u32,
    normalized: bool,
    reducer: &dyn hnp::Reducer,
    rng: &mut impl Rng,
) -> Result<bool, TuneError> {
    let bias = NonceBias {
        size: bias_size,
        position: config.bias_position,
        bias_type: config.bias_type,
    };
    let opts = HnpOptions {
        centering: centering_for(config.bias_type, config.bias_position, normalized),
        eliminate_alpha: config.eliminate_alpha,
    };

    let recovered = match config.algo {
        Algo::Ecdsa if matches!(config.bias_position, BiasPosition::Offset(_)) => {
            let BiasPosition::Offset(offset) = config.bias_position else {
                unreachable!("guarded by the match arm")
            };
            let bundle = match config.bias_type {
                BiasType::Zero => synth_ecdsa_offset_bundle(
                    config.curve,
                    offset,
                    bias_size,
                    signature_count as usize,
                    rng,
                )?,
                BiasType::Common => synth_ecdsa_offset_common_bundle(
                    config.curve,
                    offset,
                    bias_size,
                    signature_count as usize,
                    rng,
                )?,
            };
            let inst = match config.bias_type {
                BiasType::Zero => {
                    build_ecdsa_ehnp_zero_offset(config.curve, &bundle.samples, offset, bias_size)?
                }
                BiasType::Common => build_ecdsa_ehnp_common_offset(
                    config.curve,
                    &bundle.samples,
                    offset,
                    bias_size,
                )?,
            };
            let out = solve_ecdsa_ehnp(&inst, reducer, config.curve, &bundle.pubkey)?;
            matches!(out, Outcome::Success(ref k) if *k == bundle.private_key)
        }
        Algo::Schnorr if matches!(config.bias_position, BiasPosition::Offset(_)) => {
            let BiasPosition::Offset(offset) = config.bias_position else {
                unreachable!("guarded by the match arm")
            };
            let bundle = match config.bias_type {
                BiasType::Zero => synth_schnorr_offset_bundle(
                    config.curve,
                    offset,
                    bias_size,
                    signature_count as usize,
                    rng,
                )?,
                BiasType::Common => synth_schnorr_offset_common_bundle(
                    config.curve,
                    offset,
                    bias_size,
                    signature_count as usize,
                    rng,
                )?,
            };
            let inst = match config.bias_type {
                BiasType::Zero => build_schnorr_ehnp_zero_offset(
                    config.curve,
                    &bundle.samples,
                    &bundle.pubkey_x,
                    offset,
                    bias_size,
                )?,
                BiasType::Common => build_schnorr_ehnp_common_offset(
                    config.curve,
                    &bundle.samples,
                    &bundle.pubkey_x,
                    offset,
                    bias_size,
                )?,
            };
            let out = solve_schnorr_ehnp(&inst, reducer, config.curve, &bundle.pubkey_x)?;
            matches!(out, Outcome::Success(ref k) if *k == bundle.private_key)
        }
        Algo::Ecdsa => {
            let mut bundle =
                synth_ecdsa_bundle(config.curve, &bias, signature_count as usize, rng)?;
            apply_normalization(config.curve, &mut bundle, normalized, config.bias_type);
            let inst = build_ecdsa_hnp(config.curve, &bundle.samples, &bias, opts)?;
            let out = solve_ecdsa(&inst, reducer, config.curve, &bundle.pubkey)?;
            matches!(out, Outcome::Success(ref k) if *k == bundle.private_key)
        }
        Algo::Schnorr => {
            let bundle = synth_schnorr_bundle(
                config.curve,
                &bias,
                signature_count as usize,
                normalized,
                rng,
            )?;
            let inst =
                build_schnorr_hnp(config.curve, &bundle.samples, &bundle.pubkey_x, &bias, opts)?;
            let out = solve_schnorr(&inst, reducer, config.curve, &bundle.pubkey_x)?;
            matches!(out, Outcome::Success(ref k) if *k == bundle.private_key)
        }
    };
    Ok(recovered)
}

pub fn measure_unbiased_reduction(
    cell: &CellSpec,
    signature_count: u32,
    bias_size: u32,
    rng: &mut impl Rng,
) -> Result<f64, TuneError> {
    let bias = NonceBias {
        size: bias_size,
        position: cell.bias_position,
        bias_type: cell.bias_type,
    };
    let opts = HnpOptions {
        centering: centering_for(cell.bias_type, cell.bias_position, cell.normalized),
        eliminate_alpha: cell.eliminate_alpha,
    };
    let reducer = cell.reduction.to_reducer();
    let timed = TimingReducer::new(reducer.as_ref());

    match cell.algo {
        Algo::Ecdsa if matches!(cell.bias_position, BiasPosition::Offset(_)) => {
            let BiasPosition::Offset(offset) = cell.bias_position else {
                unreachable!("guarded by the match arm")
            };
            let bundle = synth_ecdsa_unbiased_bundle(cell.curve, signature_count as usize, rng)?;
            let inst = match cell.bias_type {
                BiasType::Zero => {
                    build_ecdsa_ehnp_zero_offset(cell.curve, &bundle.samples, offset, bias_size)?
                }
                BiasType::Common => {
                    build_ecdsa_ehnp_common_offset(cell.curve, &bundle.samples, offset, bias_size)?
                }
            };
            solve_ecdsa_ehnp(&inst, &timed, cell.curve, &bundle.pubkey)?;
        }
        Algo::Schnorr if matches!(cell.bias_position, BiasPosition::Offset(_)) => {
            let BiasPosition::Offset(offset) = cell.bias_position else {
                unreachable!("guarded by the match arm")
            };
            let bundle = synth_schnorr_unbiased_bundle(cell.curve, signature_count as usize, rng)?;
            let inst = match cell.bias_type {
                BiasType::Zero => build_schnorr_ehnp_zero_offset(
                    cell.curve,
                    &bundle.samples,
                    &bundle.pubkey_x,
                    offset,
                    bias_size,
                )?,
                BiasType::Common => build_schnorr_ehnp_common_offset(
                    cell.curve,
                    &bundle.samples,
                    &bundle.pubkey_x,
                    offset,
                    bias_size,
                )?,
            };
            solve_schnorr_ehnp(&inst, &timed, cell.curve, &bundle.pubkey_x)?;
        }
        Algo::Ecdsa => {
            let mut bundle =
                synth_ecdsa_unbiased_bundle(cell.curve, signature_count as usize, rng)?;
            apply_normalization(cell.curve, &mut bundle, cell.normalized, cell.bias_type);
            let inst = build_ecdsa_hnp(cell.curve, &bundle.samples, &bias, opts)?;
            solve_ecdsa(&inst, &timed, cell.curve, &bundle.pubkey)?;
        }
        Algo::Schnorr => {
            let bundle = synth_schnorr_unbiased_bundle(cell.curve, signature_count as usize, rng)?;
            let inst =
                build_schnorr_hnp(cell.curve, &bundle.samples, &bundle.pubkey_x, &bias, opts)?;
            solve_schnorr(&inst, &timed, cell.curve, &bundle.pubkey_x)?;
        }
    }
    Ok(timed.take_last()?.as_secs_f64())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cellargs::Algo;
    use crate::reduction::ReductionSpec;
    use crate::synth::canonicalise_low_s;
    use hnp::BiasPosition;
    use rand::SeedableRng;
    use rand_chacha::ChaCha20Rng;

    fn cell(bias_type: BiasType, bias_position: BiasPosition) -> CellConfig {
        CellConfig {
            curve: Curve::Secp256k1,
            algo: Algo::Ecdsa,
            bias_type,
            bias_position,
            reduction: ReductionSpec::Flatter { rhf: None },
            eliminate_alpha: true,
            trials: 1,
            success_threshold: 1,
        }
    }

    fn cell_trials(
        bias_type: BiasType,
        bias_position: BiasPosition,
        trials: u32,
        success_threshold: u32,
    ) -> CellConfig {
        CellConfig {
            trials,
            success_threshold,
            ..cell(bias_type, bias_position)
        }
    }

    #[test]
    fn trials_at_count_meets_and_runs_every_trial() {
        let (meets, ran) = trials_at_count(
            &cell_trials(BiasType::Zero, BiasPosition::Prefix, 4, 3),
            200,
            false,
            2,
            0,
        )
        .unwrap();
        assert!(
            meets,
            "4/4 trials recover a 200-bit leak → meets the 3-of-4 threshold"
        );
        assert_eq!(
            ran, 4,
            "a count that meets the threshold is never doomed → all trials run"
        );
    }

    #[test]
    fn trials_at_count_rejects_a_count_below_recovery() {
        let (meets, _ran) = trials_at_count(
            &cell_trials(BiasType::Zero, BiasPosition::Prefix, 4, 3),
            12,
            false,
            2,
            0,
        )
        .unwrap();
        assert!(
            !meets,
            "2 signatures cannot recover a 12-bit leak → count rejected"
        );
    }

    #[test]
    fn min_signature_count_finds_the_floor_with_multiple_trials() {
        let count = min_signature_count(
            &cell_trials(BiasType::Zero, BiasPosition::Prefix, 4, 3),
            200,
            false,
            0,
        )
        .unwrap()
        .expect("a 200-bit leak recovers within nbits");
        assert_eq!(count, 2);
    }

    #[test]
    fn search_count_gives_up_past_nbits() {
        let mut judged = Vec::new();
        let result = search_count(Curve::Secp256k1, BiasType::Zero, 64, |count| {
            judged.push(count);
            Ok(false)
        })
        .unwrap();
        assert_eq!(result, None, "no count recovers → give up with None");
        assert_eq!(
            *judged.first().unwrap(),
            4,
            "starts at the information floor"
        );
        assert_eq!(*judged.last().unwrap(), 256, "caps at nbits");
        assert_eq!(
            judged.len(),
            253,
            "judges the inclusive [start, nbits] range"
        );
    }

    #[test]
    fn search_count_returns_first_meeting_count() {
        let mut max_judged = 0;
        let result = search_count(Curve::Secp256k1, BiasType::Zero, 64, |count| {
            max_judged = count;
            Ok(count >= 6)
        })
        .unwrap();
        assert_eq!(result, Some(6), "first accepted count wins");
        assert_eq!(max_judged, 6, "no count past the winner is judged");
    }

    #[test]
    fn min_signature_count_recovers_zero_offset() {
        let count = min_signature_count(
            &cell(BiasType::Zero, BiasPosition::Offset(64)),
            128,
            false,
            0,
        )
        .unwrap()
        .expect("a zero-offset 128-bit middle leak recovers within nbits");
        assert!(count >= 2, "zero-offset needs at least the HNP floor");
    }

    #[test]
    fn min_signature_count_recovers_common_offset() {
        let count = min_signature_count(
            &cell(BiasType::Common, BiasPosition::Offset(64)),
            128,
            false,
            0,
        )
        .unwrap()
        .expect("a common-offset 128-bit middle leak recovers within nbits");
        assert!(count >= 3, "common-offset needs at least the common floor");
    }

    fn schnorr_offset_cell(bias_type: BiasType, offset: u32) -> CellConfig {
        CellConfig {
            algo: Algo::Schnorr,
            eliminate_alpha: false,
            ..cell(bias_type, BiasPosition::Offset(offset))
        }
    }

    #[test]
    fn min_signature_count_recovers_schnorr_zero_offset() {
        let count = min_signature_count(&schnorr_offset_cell(BiasType::Zero, 64), 128, false, 0)
            .unwrap()
            .expect("a Schnorr zero-offset 128-bit middle leak recovers within nbits");
        assert!(count >= 2, "zero-offset needs at least the HNP floor");
    }

    #[test]
    fn min_signature_count_recovers_schnorr_common_offset() {
        let count = min_signature_count(&schnorr_offset_cell(BiasType::Common, 64), 128, false, 0)
            .unwrap()
            .expect("a Schnorr common-offset 128-bit middle leak recovers within nbits");
        assert!(count >= 3, "common-offset needs at least the common floor");
    }

    #[test]
    fn count_floor_is_two_for_zero_three_for_common() {
        assert_eq!(count_floor(BiasType::Zero), 2);
        assert_eq!(count_floor(BiasType::Common), 3);
    }

    #[test]
    fn count_search_starts_at_the_information_floor() {
        assert_eq!(count_search_start(Curve::Secp256k1, BiasType::Zero, 200), 2);
        assert_eq!(count_search_start(Curve::Secp256k1, BiasType::Zero, 64), 4);
        assert_eq!(
            count_search_start(Curve::Secp256k1, BiasType::Common, 200),
            3
        );
    }

    #[test]
    fn min_signature_count_finds_the_floor_for_a_large_leak() {
        let count = min_signature_count(&cell(BiasType::Zero, BiasPosition::Prefix), 200, false, 0)
            .unwrap()
            .expect("a 200-bit leak recovers within nbits");
        assert_eq!(count, 2, "200-bit leak should need only the floor count");
    }

    #[test]
    fn min_signature_count_needs_more_signatures_for_a_smaller_leak() {
        let count = min_signature_count(&cell(BiasType::Zero, BiasPosition::Prefix), 64, false, 0)
            .unwrap()
            .expect("a 64-bit leak recovers within nbits");
        assert_eq!(
            count, 4,
            "64-bit leak should recover at the info floor of 4 signatures"
        );
    }

    #[test]
    fn normalized_zero_border_split_follows_derived_centering() {
        assert!(
            min_signature_count(&cell(BiasType::Zero, BiasPosition::Prefix), 12, true, 0)
                .unwrap()
                .is_some(),
            "normalized zero must recover within nbits (derived centering=false)",
        );

        let curve = Curve::Secp256k1;
        let bias = NonceBias {
            size: 12,
            position: BiasPosition::Prefix,
            bias_type: BiasType::Zero,
        };
        let mut rng = ChaCha20Rng::seed_from_u64(0);
        let mut bundle = synth_ecdsa_bundle(curve, &bias, 24, &mut rng).unwrap();
        let flipped = canonicalise_low_s(curve, &mut bundle);
        assert!(
            flipped > 0 && flipped < bundle.samples.len(),
            "bundle must be mixed-orientation, flipped={flipped}",
        );

        let reducer = ReductionSpec::Flatter { rhf: None }.to_reducer();
        let solve = |normalized: bool| {
            let opts = HnpOptions {
                centering: centering_for(BiasType::Zero, BiasPosition::Prefix, normalized),
                eliminate_alpha: true,
            };
            let inst = build_ecdsa_hnp(curve, &bundle.samples, &bias, opts).unwrap();
            solve_ecdsa(&inst, reducer.as_ref(), curve, &bundle.pubkey).unwrap()
        };
        assert_eq!(
            solve(true),
            Outcome::Success(bundle.private_key.clone()),
            "normalized cell (derived centering=false) recovers the canonicalised bundle",
        );
        assert_eq!(
            solve(false),
            Outcome::Failure,
            "raw cell (derived centering=true) fails on the canonicalised bundle",
        );
    }

    #[test]
    fn common_raw_recovers_above_bruteforce_n() {
        let count =
            min_signature_count(&cell(BiasType::Common, BiasPosition::Prefix), 40, false, 0)
                .unwrap()
                .expect("raw common must recover within nbits, above the brute-force bound");
        assert!(
            count > 3,
            "expected count above the brute-force bound, got {count}"
        );
    }

    #[test]
    fn measure_unbiased_reduction_times_an_ecdsa_prefix_cell() {
        let cell = CellSpec {
            curve: Curve::Secp256k1,
            algo: Algo::Ecdsa,
            bias_type: BiasType::Zero,
            bias_position: BiasPosition::Prefix,
            eliminate_alpha: true,
            reduction: ReductionSpec::Flatter { rhf: None },
            normalized: false,
        };
        let mut rng = ChaCha20Rng::seed_from_u64(0);
        let secs = measure_unbiased_reduction(&cell, 4, 200, &mut rng).unwrap();
        assert!(
            secs > 0.0,
            "a reduction takes positive wall time, got {secs}"
        );
    }

    #[test]
    fn measure_unbiased_reduction_times_a_schnorr_cell() {
        let cell = CellSpec {
            curve: Curve::Secp256k1,
            algo: Algo::Schnorr,
            bias_type: BiasType::Zero,
            bias_position: BiasPosition::Prefix,
            eliminate_alpha: true,
            reduction: ReductionSpec::Flatter { rhf: None },
            normalized: false,
        };
        let mut rng = ChaCha20Rng::seed_from_u64(0);
        let secs = measure_unbiased_reduction(&cell, 4, 200, &mut rng).unwrap();
        assert!(
            secs > 0.0,
            "a Schnorr reduction takes positive time, got {secs}"
        );
    }

    #[test]
    fn measure_unbiased_reduction_times_offset_cells() {
        for bias_type in [BiasType::Zero, BiasType::Common] {
            let cell = CellSpec {
                curve: Curve::Secp256k1,
                algo: Algo::Ecdsa,
                bias_type,
                bias_position: BiasPosition::Offset(64),
                eliminate_alpha: false,
                reduction: ReductionSpec::Flatter { rhf: None },
                normalized: false,
            };
            let mut rng = ChaCha20Rng::seed_from_u64(0);
            let secs = measure_unbiased_reduction(&cell, 4, 128, &mut rng).unwrap();
            assert!(
                secs > 0.0,
                "an offset {bias_type:?} reduction takes positive time, got {secs}"
            );
        }
    }

    #[test]
    fn measure_unbiased_reduction_times_schnorr_offset_cells() {
        for bias_type in [BiasType::Zero, BiasType::Common] {
            let cell = CellSpec {
                curve: Curve::Secp256k1,
                algo: Algo::Schnorr,
                bias_type,
                bias_position: BiasPosition::Offset(64),
                eliminate_alpha: false,
                reduction: ReductionSpec::Flatter { rhf: None },
                normalized: false,
            };
            let mut rng = ChaCha20Rng::seed_from_u64(0);
            let secs = measure_unbiased_reduction(&cell, 4, 128, &mut rng).unwrap();
            assert!(
                secs > 0.0,
                "a Schnorr offset {bias_type:?} reduction takes positive time, got {secs}"
            );
        }
    }
}
