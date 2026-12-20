use std::time::{Duration, Instant};

use biased_nonces_schemas::biased_nonces::v1 as pb;
use curve_ops::eddsa::EddsaCurve;
use curve_ops::Curve;
use rand::{Rng, SeedableRng};
use rand_chacha::ChaCha20Rng;

use super::cli::{MeasureAlgo, MeasureCurve};
use crate::synth::{synth_ecdsa_unbiased_bundle, synth_eddsa_unbiased_bundle};

use super::error::MeasureError;

pub fn measure_snapshot_decode(
    curve: MeasureCurve,
    algo: MeasureAlgo,
    snapshot_size: u32,
    reps: u32,
    seed: u64,
) -> Result<Duration, MeasureError> {
    if snapshot_size == 0 {
        return Err(MeasureError::Config("snapshot_size must be > 0".into()));
    }
    let (job, pubkey) = build_job(curve, algo, snapshot_size, seed)?;
    let decode = || -> Result<Duration, MeasureError> {
        let start = Instant::now();
        match curve {
            MeasureCurve::Weierstrass(c) => {
                worker::run::decode_embedded_sigs(&job, c)
                    .map_err(|(reason, msg)| MeasureError::Solve(format!("{reason}: {msg}")))?;
                let pb_algo = match algo {
                    MeasureAlgo::Ecdsa => pb::Algo::Ecdsa,
                    MeasureAlgo::Schnorr => pb::Algo::Schnorr,
                    MeasureAlgo::Eddsa => {
                        return Err(MeasureError::Config(
                            "EDDSA algo on a Weierstrass curve".into(),
                        ))
                    }
                };
                worker::dispatch::decode_pubkey(c, pb_algo, &pubkey)
                    .map_err(MeasureError::Solve)?;
            }
            MeasureCurve::Eddsa(e) => {
                worker::run::decode_embedded_sigs_eddsa(&job, e)
                    .map_err(|(reason, msg)| MeasureError::Solve(format!("{reason}: {msg}")))?;
                worker::dispatch::decode_pubkey_eddsa(e, &pubkey).map_err(MeasureError::Solve)?;
            }
        }
        Ok(start.elapsed())
    };
    decode()?;
    let mut best = Duration::MAX;
    for _ in 0..reps {
        best = best.min(decode()?);
    }
    Ok(best)
}

fn build_job(
    curve: MeasureCurve,
    algo: MeasureAlgo,
    snapshot_size: u32,
    seed: u64,
) -> Result<(pb::AttackJob, Vec<u8>), MeasureError> {
    let mut rng = ChaCha20Rng::seed_from_u64(seed ^ (snapshot_size as u64));
    match curve {
        MeasureCurve::Weierstrass(c) => {
            let fw = c.field_bytes();
            let rand_field = |rng: &mut ChaCha20Rng| -> Vec<u8> {
                let mut v = vec![0u8; fw];
                rng.fill(&mut v[..]);
                v[0] |= 1;
                v
            };
            let signatures: Vec<pb::EmbeddedSig> = (0..snapshot_size)
                .map(|_| pb::EmbeddedSig {
                    r: rand_field(&mut rng).into(),
                    s: rand_field(&mut rng).into(),
                    msg_hash: rand_field(&mut rng).into(),
                })
                .collect();
            let bundle = synth_ecdsa_unbiased_bundle(c, 1, &mut rng)?;
            let (pb_algo, pubkey) = match algo {
                MeasureAlgo::Ecdsa => (pb::Algo::Ecdsa, c.sec1_compress(&bundle.pubkey)),
                MeasureAlgo::Schnorr => {
                    let x = match &bundle.pubkey {
                        curve_ops::AffinePoint::Affine { x, .. } => x.clone(),
                        curve_ops::AffinePoint::Infinity => {
                            return Err(MeasureError::Solve("synth pubkey at infinity".into()))
                        }
                    };
                    (pb::Algo::Schnorr, c.encode_field_be(&x))
                }
                MeasureAlgo::Eddsa => {
                    return Err(MeasureError::Config(
                        "EDDSA algo on a Weierstrass curve".into(),
                    ))
                }
            };
            let job = pb::AttackJob {
                pubkey: pubkey.clone().into(),
                curve: pb_curve(c) as i32,
                algo: pb_algo as i32,
                source: "measure".to_string(),
                signatures,
                ..Default::default()
            };
            Ok((job, pubkey))
        }
        MeasureCurve::Eddsa(e) => {
            let width = e.encoding_len();
            let rand_field = |rng: &mut ChaCha20Rng| -> Vec<u8> {
                let mut v = vec![0u8; width];
                rng.fill(&mut v[..]);
                v[0] |= 1;
                v
            };
            let signatures: Vec<pb::EmbeddedSig> = (0..snapshot_size)
                .map(|_| pb::EmbeddedSig {
                    r: rand_field(&mut rng).into(),
                    s: rand_field(&mut rng).into(),
                    msg_hash: rand_field(&mut rng).into(),
                })
                .collect();
            let bundle = synth_eddsa_unbiased_bundle(e, 1, &mut rng)?;
            let pubkey = bundle.pubkey_enc;
            let job = pb::AttackJob {
                pubkey: pubkey.clone().into(),
                curve: pb_eddsa_curve(e) as i32,
                algo: pb::Algo::Eddsa as i32,
                source: "measure".to_string(),
                signatures,
                ..Default::default()
            };
            Ok((job, pubkey))
        }
    }
}

fn pb_curve(curve: Curve) -> pb::Curve {
    match curve {
        Curve::Secp256k1 => pb::Curve::Secp256k1,
        Curve::Secp256r1 => pb::Curve::Secp256r1,
        Curve::Secp384r1 => pb::Curve::Secp384r1,
        Curve::Secp521r1 => pb::Curve::Secp521r1,
        Curve::BrainpoolP256r1 => pb::Curve::Brainpoolp256r1,
        Curve::BrainpoolP384r1 => pb::Curve::Brainpoolp384r1,
        Curve::BrainpoolP512r1 => pb::Curve::Brainpoolp512r1,
    }
}

fn pb_eddsa_curve(curve: EddsaCurve) -> pb::Curve {
    match curve {
        EddsaCurve::Ed25519 => pb::Curve::Edwards25519,
        EddsaCurve::Ed448 => pb::Curve::Edwards448,
    }
}
