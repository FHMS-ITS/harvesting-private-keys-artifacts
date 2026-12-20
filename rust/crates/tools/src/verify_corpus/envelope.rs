use curve_ops::eddsa::EddsaCurve;
use curve_ops::Curve;
use hnp::{BiasPosition, BiasType};

#[derive(Clone, Copy, Debug)]
pub struct Cell {
    pub curve: Curve,
    pub algo: Algo,
    pub bias_type: BiasType,
    pub bias_position: BiasPosition,
    pub bias_size: u32,
    pub signature_count: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Algo {
    Ecdsa,
    Schnorr,
}

const ECDSA_CURVES: [Curve; 7] = [
    Curve::Secp256k1,
    Curve::Secp256r1,
    Curve::Secp384r1,
    Curve::Secp521r1,
    Curve::BrainpoolP256r1,
    Curve::BrainpoolP384r1,
    Curve::BrainpoolP512r1,
];

const SCHNORR_CURVES: [Curve; 1] = [Curve::Secp256k1];

const BIAS_CLASSES: [(BiasType, BiasPosition); 4] = [
    (BiasType::Zero, BiasPosition::Prefix),
    (BiasType::Zero, BiasPosition::Suffix),
    (BiasType::Common, BiasPosition::Prefix),
    (BiasType::Common, BiasPosition::Suffix),
];

const SIGNATURE_COUNTS: [u32; 2] = [4, 8];

const UNKNOWN_BITS_PER_NONCE: u32 = 24;

pub fn nbits_for(curve: Curve) -> u32 {
    nbits(curve)
}

fn nbits(curve: Curve) -> u32 {
    match curve {
        Curve::Secp256k1 | Curve::Secp256r1 | Curve::BrainpoolP256r1 => 256,
        Curve::Secp384r1 | Curve::BrainpoolP384r1 => 384,
        Curve::Secp521r1 => 521,
        Curve::BrainpoolP512r1 => 512,
    }
}

pub fn success_cells() -> Vec<Cell> {
    let mut cells = Vec::new();
    for &curve in &ECDSA_CURVES {
        emit_cells_for(curve, Algo::Ecdsa, &mut cells);
    }
    for &curve in &SCHNORR_CURVES {
        emit_cells_for(curve, Algo::Schnorr, &mut cells);
    }
    cells
}

fn emit_cells_for(curve: Curve, algo: Algo, out: &mut Vec<Cell>) {
    let bits = nbits(curve);
    let bias_size = bits - UNKNOWN_BITS_PER_NONCE;
    for &(bias_type, bias_position) in &BIAS_CLASSES {
        for &signature_count in &SIGNATURE_COUNTS {
            out.push(Cell {
                curve,
                algo,
                bias_type,
                bias_position,
                bias_size,
                signature_count,
            });
        }
    }
}

pub fn failure_pairs() -> Vec<(Curve, Algo)> {
    let mut out = Vec::new();
    for &c in &ECDSA_CURVES {
        out.push((c, Algo::Ecdsa));
    }
    for &c in &SCHNORR_CURVES {
        out.push((c, Algo::Schnorr));
    }
    out
}

pub fn dup_r_curves() -> Vec<Curve> {
    ECDSA_CURVES.to_vec()
}

pub fn threshold_cross_pair() -> (u32, u32) {
    (SIGNATURE_COUNTS[0], SIGNATURE_COUNTS[1])
}

const EDDSA_CURVES: [EddsaCurve; 2] = [EddsaCurve::Ed25519, EddsaCurve::Ed448];

#[derive(Clone, Copy, Debug)]
pub struct EddsaCell {
    pub curve: EddsaCurve,
    pub bias_type: BiasType,
    pub bias_position: BiasPosition,
    pub bias_size: u32,
    pub signature_count: u32,
}

pub fn eddsa_nbits_for(curve: EddsaCurve) -> u32 {
    curve.order().bits() as u32
}

pub fn eddsa_success_cells() -> Vec<EddsaCell> {
    let mut cells = Vec::new();
    for &curve in &EDDSA_CURVES {
        let bias_size = eddsa_nbits_for(curve) - UNKNOWN_BITS_PER_NONCE;
        for &(bias_type, bias_position) in &BIAS_CLASSES {
            for &signature_count in &SIGNATURE_COUNTS {
                cells.push(EddsaCell {
                    curve,
                    bias_type,
                    bias_position,
                    bias_size,
                    signature_count,
                });
            }
        }
    }
    cells
}

pub fn eddsa_failure_curves() -> Vec<EddsaCurve> {
    EDDSA_CURVES.to_vec()
}

pub fn eddsa_dup_nonce_curves() -> Vec<EddsaCurve> {
    EDDSA_CURVES.to_vec()
}

pub const SYNTH_SOURCE: &str = "verify-pipeline-synth";

pub const BACKFILL_SOURCE: &str = "verify-pipeline-synth";
