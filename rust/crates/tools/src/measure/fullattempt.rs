use std::time::{Duration, Instant};

use hnp::{BiasPosition, BiasType, HnpOptions};
use rand::SeedableRng;
use rand_chacha::ChaCha20Rng;

use super::cli::{MeasureAlgo, MeasureCurve};
use crate::reduction::ReductionSpec;
use crate::synth::{
    apply_normalization, synth_ecdsa_unbiased_bundle, synth_eddsa_unbiased_bundle,
    synth_schnorr_unbiased_bundle,
};

use super::cells::MeasureCell;
use super::error::MeasureError;

const WARMUP_SEED_MIX: u64 = 0xDEAD_0000_0000_0000;

pub fn measure_full_attempt(
    cell: &MeasureCell,
    curve: MeasureCurve,
    algo: MeasureAlgo,
    reduction: &ReductionSpec,
    reps: u32,
    seed: u64,
) -> Result<Duration, MeasureError> {
    let cell_mix = canonical_seed(cell);
    run_once(
        cell,
        curve,
        algo,
        reduction,
        ChaCha20Rng::seed_from_u64(seed ^ cell_mix ^ WARMUP_SEED_MIX),
    )?;
    let mut best = Duration::MAX;
    for rep in 0..reps {
        let rng = ChaCha20Rng::seed_from_u64(seed ^ cell_mix ^ ((rep as u64 + 1) << 32));
        best = best.min(run_once(cell, curve, algo, reduction, rng)?);
    }
    Ok(best)
}

fn run_once(
    cell: &MeasureCell,
    curve: MeasureCurve,
    algo: MeasureAlgo,
    reduction: &ReductionSpec,
    mut rng: impl rand::Rng,
) -> Result<Duration, MeasureError> {
    let bias = cell.nonce_bias();
    let opts = HnpOptions {
        centering: cell.centering,
        eliminate_alpha: cell.eliminate_alpha,
    };
    let reducer = reduction.to_reducer();
    let source_normalized = match (cell.bias_type, cell.bias_position) {
        (BiasType::Zero, BiasPosition::Prefix | BiasPosition::Suffix) => cell.normalized,
        (BiasType::Common, BiasPosition::Prefix | BiasPosition::Suffix) => {
            cell.reconcile_orientation
        }
        _ => false,
    };

    match (curve, algo) {
        (MeasureCurve::Weierstrass(c), MeasureAlgo::Ecdsa) => {
            let mut bundle =
                synth_ecdsa_unbiased_bundle(c, cell.signature_count as usize, &mut rng)?;
            apply_normalization(c, &mut bundle, source_normalized, cell.bias_type);
            let start = Instant::now();
            worker::dispatch::solve_ecdsa_attempt(
                c,
                cell.reconcile_orientation,
                &bundle.samples,
                &bias,
                opts,
                reducer.as_ref(),
                &bundle.pubkey,
                &mut Vec::new(),
            )
            .map_err(MeasureError::Solve)?;
            Ok(start.elapsed())
        }
        (MeasureCurve::Weierstrass(c), MeasureAlgo::Schnorr) => {
            let bundle = synth_schnorr_unbiased_bundle(c, cell.signature_count as usize, &mut rng)?;
            let start = Instant::now();
            worker::dispatch::solve_schnorr_attempt(
                c,
                &bundle.samples,
                &bundle.pubkey_x,
                &bias,
                opts,
                reducer.as_ref(),
                cell.reconcile_orientation,
                &mut Vec::new(),
            )
            .map_err(MeasureError::Solve)?;
            Ok(start.elapsed())
        }
        (MeasureCurve::Eddsa(e), MeasureAlgo::Eddsa) => {
            let bundle = synth_eddsa_unbiased_bundle(e, cell.signature_count as usize, &mut rng)?;
            let start = Instant::now();
            worker::dispatch::solve_eddsa_attempt(
                e,
                &bundle.samples,
                &bundle.pubkey_enc,
                &bias,
                opts,
                reducer.as_ref(),
            )
            .map_err(MeasureError::Solve)?;
            Ok(start.elapsed())
        }
        (c, a) => Err(MeasureError::Config(format!(
            "curve/algo family mismatch: {} with {}",
            c.canonical_name(),
            a.name()
        ))),
    }
}

fn canonical_seed(cell: &MeasureCell) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for b in cell.canonical().bytes() {
        h ^= b as u64;
        h = h.wrapping_mul(0x0000_0100_0000_01b3);
    }
    h
}
