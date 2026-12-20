use std::path::PathBuf;

use clap::Parser;
use curve_ops::eddsa::EddsaCurve;
use curve_ops::Curve;

use crate::cellargs::{resolve_jobs, resolve_reduction};
use crate::reduction::ReductionSpec;

#[derive(Clone, Copy, Debug)]
pub enum MeasureCurve {
    Weierstrass(Curve),
    Eddsa(EddsaCurve),
}

impl MeasureCurve {
    pub fn canonical_name(&self) -> &'static str {
        match self {
            MeasureCurve::Weierstrass(c) => c.canonical_name(),
            MeasureCurve::Eddsa(EddsaCurve::Ed25519) => "EDWARDS25519",
            MeasureCurve::Eddsa(EddsaCurve::Ed448) => "EDWARDS448",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MeasureAlgo {
    Ecdsa,
    Schnorr,
    Eddsa,
}

impl MeasureAlgo {
    pub fn name(self) -> &'static str {
        match self {
            MeasureAlgo::Ecdsa => "ECDSA",
            MeasureAlgo::Schnorr => "SCHNORR",
            MeasureAlgo::Eddsa => "EDDSA",
        }
    }

    fn parse(name: &str) -> Result<MeasureAlgo, MeasureError> {
        match name {
            "ECDSA" => Ok(MeasureAlgo::Ecdsa),
            "SCHNORR" => Ok(MeasureAlgo::Schnorr),
            "EDDSA" => Ok(MeasureAlgo::Eddsa),
            other => Err(MeasureError::Config(format!(
                "unknown algo {other:?} (want ECDSA | SCHNORR | EDDSA)"
            ))),
        }
    }
}

pub const DEFAULT_SHARDS: usize = 1024;

use super::cells::Config;
use super::error::MeasureError;

/// `tools measure-backfill-timing` — measure the full per-attempt time-to-fail
/// (build → reduce → decode → predicate) per collapsed-frontier cell for
/// one (curve, algo, reduction), plus the per-job snapshot-decode overhead, into a
/// committed timing table the backfill core-hour estimator consumes. Resumable:
/// re-run the same command to continue after a crash (D13).
///
/// `--jobs 1` is the intrinsic, uncontended floor — run it on an idle box (fleet
/// down) under `OPENBLAS_NUM_THREADS=1 OMP_NUM_THREADS=1`. `--jobs > 1` (the
/// default fans across `available_parallelism()` processes) is far faster but a
/// CONTENDED measurement — concurrent reductions share memory bandwidth — and is
/// marked `parallel-contended-min-of-reps`, NOT the intrinsic floor:
///
///   OPENBLAS_NUM_THREADS=1 OMP_NUM_THREADS=1 \
///     cargo run -p tools --release -- measure-backfill-timing \
///       --curve SECP256K1 --algo ECDSA --reduction bkz --block-size 20 \
///       --config config/attack-params.json --reps 5 --jobs 160 \
///       --out data/backfill-timing/SECP256K1_ECDSA_bkz.json
///
/// The full-curve run is a manual operator artifact, NOT part of `pixi run all`.
#[derive(Parser, Debug)]
pub struct MeasureArgs {
    /// Curve (canonical name, e.g. SECP256K1 or EDWARDS25519).
    #[arg(long)]
    pub curve: String,
    /// Signature algorithm: ECDSA | SCHNORR | EDDSA.
    #[arg(long)]
    pub algo: String,
    /// Reduction: flatter | lll | bkz.
    #[arg(long)]
    pub reduction: String,
    #[arg(long)]
    pub rhf: Option<f64>,
    #[arg(long)]
    pub delta: Option<f64>,
    #[arg(long)]
    pub eta: Option<f64>,
    #[arg(long)]
    pub block_size: Option<u32>,
    #[arg(long)]
    pub max_loops: Option<u32>,
    #[arg(long)]
    pub precision: Option<u32>,
    /// The formula params.json (the cell set derives from the SAME formula the
    /// Go scheduler uses; pinned by the feasible-fixture golden test).
    #[arg(long)]
    pub config: PathBuf,
    /// min-of-reps count (>= 1). The minimum over reps is the uncontended floor.
    #[arg(long)]
    pub reps: u32,
    /// Output timing-table JSON path.
    #[arg(long)]
    pub out: PathBuf,
    /// RNG seed for the synthesised unbiased instances (documented default).
    #[arg(long, default_value_t = 0)]
    pub seed: u64,
    /// Max concurrent shard child processes. Each shard runs single-threaded
    /// (fplll is not thread-safe), so parallelism is across processes;
    /// the parent only spawns/waits. A parallel run (jobs > 1) is a CONTENDED
    /// measurement (marked `parallel-contended-min-of-reps`), not the intrinsic
    /// floor. Defaults to the machine's available parallelism; pass `1` for the
    /// single-process intrinsic-floor measurement.
    #[arg(long)]
    pub jobs: Option<usize>,
    /// Number of checkpoint shards the cell set is round-robin partitioned into
    /// (resume granularity + work-stealing units). Decoupled from `--jobs`.
    /// Defaults to `DEFAULT_SHARDS`.
    #[arg(long)]
    pub shards: Option<usize>,
    /// Internal: measure only the shard at this index and exit. The parent sets it
    /// on each child it fans out; not for direct use.
    #[arg(long, hide = true)]
    pub only_unit: Option<usize>,
    /// Measure ONLY the cells + overhead sizes in this JSON miss-list (the
    /// estimator's per-cell cache-miss fill) instead of deriving the set
    /// from the config's measurement_cells. --config still supplies the curve
    /// formula and is the membership source the listed coordinates are validated
    /// against (a coordinate the scheduler would never emit is rejected loud).
    #[arg(long)]
    pub cells: Option<PathBuf>,
}

pub struct Resolved {
    pub curve: MeasureCurve,
    pub algo: MeasureAlgo,
    pub reduction: ReductionSpec,
    pub config: Config,
    pub reps: u32,
    pub out: PathBuf,
    pub seed: u64,
    pub jobs: usize,
    pub shards: usize,
    pub only_unit: Option<usize>,
    pub cells: Option<PathBuf>,
}

impl MeasureArgs {
    pub fn resolve(&self) -> Result<Resolved, MeasureError> {
        let curve = match Curve::from_canonical_name(&self.curve) {
            Some(c) => MeasureCurve::Weierstrass(c),
            None => match self.curve.as_str() {
                "EDWARDS25519" => MeasureCurve::Eddsa(EddsaCurve::Ed25519),
                "EDWARDS448" => MeasureCurve::Eddsa(EddsaCurve::Ed448),
                _ => return Err(MeasureError::UnknownCurve(self.curve.clone())),
            },
        };
        let algo = MeasureAlgo::parse(&self.algo)?;
        let reduction = resolve_reduction(
            &self.reduction,
            self.rhf,
            self.delta,
            self.eta,
            self.block_size,
            self.max_loops,
            self.precision,
        )?;
        if self.reps < 1 {
            return Err(MeasureError::Config("--reps must be >= 1".into()));
        }
        let raw = std::fs::read(&self.config)
            .map_err(|e| MeasureError::Io(format!("read config {:?}: {e}", self.config)))?;
        let config = Config::load_bytes(&raw)?;
        let jobs = resolve_jobs(self.jobs)?;
        let shards = match self.shards {
            Some(0) => return Err(MeasureError::Config("--shards must be >= 1".into())),
            Some(n) => n,
            None => DEFAULT_SHARDS,
        };
        Ok(Resolved {
            curve,
            algo,
            reduction,
            config,
            reps: self.reps,
            out: self.out.clone(),
            seed: self.seed,
            jobs,
            shards,
            only_unit: self.only_unit,
            cells: self.cells.clone(),
        })
    }
}
