use std::path::PathBuf;

use clap::{ArgAction, Args};

/// `tools ae-lattice`: run every key's planned ladder through the production worker path.
#[derive(Args, Debug)]
pub struct AeLatticeArgs {
    /// `bn ae-detect`'s lattice-jobs JSONL (bn.ae.e2-lattice-jobs/v1).
    #[arg(long)]
    pub jobs_in: PathBuf,
    /// Output JSONL (bn.ae.e2-lattice/v1).
    #[arg(long)]
    pub out: PathBuf,
    /// Child processes (fplll is not thread-safe). Required, >= 1.
    #[arg(long)]
    pub procs: usize,
    /// Internal child mode (set by the parent only): run exactly this key.
    #[arg(long, hide = true)]
    pub only_key: Option<String>,
}

/// `tools ae-rung`: hold-out success rate of one scheduler cell on fresh synthetic keys.
#[derive(Args, Debug)]
pub struct AeRungArgs {
    /// The formula attack-params.json.
    #[arg(long)]
    pub config: PathBuf,
    /// Curve (SECP256K1 | SECP256R1 | SECP384R1 | SECP521R1 | EDWARDS25519 | EDWARDS448).
    #[arg(long)]
    pub curve: String,
    /// Algo (ECDSA | SCHNORR | EDDSA).
    #[arg(long)]
    pub algo: String,
    /// Bias class: {zero,common}-{prefix,suffix,offset}.
    #[arg(long)]
    pub class: String,
    /// Source orientation, explicit true|false.
    #[arg(long, action = ArgAction::Set, required = true)]
    pub source_normalized: Option<bool>,
    /// Planted bias size in bits.
    #[arg(long)]
    pub bias: u32,
    /// Signature count per key; (class, bias, count) must be one cell of the scheduler's ladder.
    #[arg(long)]
    pub count: u32,
    /// Interior bit offset; required iff the class is *-offset.
    #[arg(long)]
    pub offset: Option<u32>,
    /// Number of fresh keys.
    #[arg(long)]
    pub trials: u32,
    /// RNG seed.
    #[arg(long)]
    pub seed: u64,
    /// Output JSON (bn.ae.e3-rung/v1).
    #[arg(long)]
    pub out: PathBuf,
}
