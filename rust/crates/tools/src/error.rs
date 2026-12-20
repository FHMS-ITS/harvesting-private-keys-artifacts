use std::fmt;

#[derive(Debug)]
pub enum TuneError {
    NonceOutOfRange,
    DegenerateSignature,
    UnknownCurve(String),
    UnknownAlgo(String),
    NormalizationRequired,
    NormalizedRequiresZero,
    InvalidBiasClass(String),
    OffsetsRequired,
    OffsetsNotAllowed,
    InvalidOffset(String),
    OffsetEliminateAlphaUnsupported,
    MismatchedReductionFlag { reduction: String, flag: String },
    MissingReductionFlag { reduction: String, flag: String },
    UnknownReduction(String),
    InvalidValue(String),
    CalibrationFailed { failed: usize, total: usize },
    ReductionNotTimed,
    Build(hnp::HnpError),
    BuildEhnp(hnp::ehnp::EhnpError),
    Reduce(hnp::ReduceError),
    Io(std::io::Error),
    Serialize(serde_json::Error),
}

impl From<hnp::HnpError> for TuneError {
    fn from(e: hnp::HnpError) -> Self {
        TuneError::Build(e)
    }
}

impl From<hnp::ehnp::EhnpError> for TuneError {
    fn from(e: hnp::ehnp::EhnpError) -> Self {
        TuneError::BuildEhnp(e)
    }
}

impl From<hnp::ReduceError> for TuneError {
    fn from(e: hnp::ReduceError) -> Self {
        TuneError::Reduce(e)
    }
}

impl From<std::io::Error> for TuneError {
    fn from(e: std::io::Error) -> Self {
        TuneError::Io(e)
    }
}

impl From<serde_json::Error> for TuneError {
    fn from(e: serde_json::Error) -> Self {
        TuneError::Serialize(e)
    }
}

impl fmt::Display for TuneError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            TuneError::NonceOutOfRange => {
                write!(f, "synthesised nonce out of range [1, n)")
            }
            TuneError::DegenerateSignature => {
                write!(f, "synthesised signature was degenerate (r==0 or s==0) after retries")
            }
            TuneError::UnknownCurve(s) => write!(f, "unknown curve {s:?}"),
            TuneError::UnknownAlgo(s) => write!(f, "unknown algo {s:?} (want ECDSA or SCHNORR)"),
            TuneError::NormalizationRequired => write!(
                f,
                "an orientation is required: pass --normalized (the scheme's ±k convention) and/or --no-normalized (raw)"
            ),
            TuneError::NormalizedRequiresZero => write!(
                f,
                "common/offset bias requires --no-normalized; --normalized alone cannot tune it (orientation is reconciled at attack time, not in the lattice)"
            ),
            TuneError::InvalidBiasClass(s) => write!(
                f,
                "invalid bias class {s:?} (want {{zero,common}}-{{prefix,suffix}}, or {{zero,common}}-offset with --offsets)"
            ),
            TuneError::OffsetsRequired => write!(
                f,
                "an offset bias class ({{zero,common}}-offset) requires --offsets"
            ),
            TuneError::OffsetsNotAllowed => write!(
                f,
                "--offsets is only valid with an offset bias class ({{zero,common}}-offset)"
            ),
            TuneError::InvalidOffset(msg) => write!(f, "{msg}"),
            TuneError::OffsetEliminateAlphaUnsupported => write!(
                f,
                "offset (EHNP) cells retain α by construction; --eliminate-alpha true is unsupported for an offset bias class (the α-eliminated EHNP form was removed)"
            ),
            TuneError::MismatchedReductionFlag { reduction, flag } => {
                write!(f, "reduction {reduction:?} does not use flag --{flag}")
            }
            TuneError::MissingReductionFlag { reduction, flag } => {
                write!(f, "reduction {reduction:?} requires flag --{flag}")
            }
            TuneError::UnknownReduction(s) => {
                write!(f, "unknown reduction {s:?} (want flatter|lll|bkz)")
            }
            TuneError::InvalidValue(msg) => write!(f, "{msg}"),
            TuneError::CalibrationFailed { failed, total } => write!(
                f,
                "{failed} of {total} cell(s) failed calibration (see the per-cell reasons above)"
            ),
            TuneError::ReductionNotTimed => {
                write!(f, "solve completed without timing the reduction (internal invariant)")
            }
            TuneError::Build(e) => write!(f, "building HNP instance failed: {e:?}"),
            TuneError::BuildEhnp(e) => write!(f, "building EHNP (offset) instance failed: {e:?}"),
            TuneError::Reduce(e) => write!(f, "reduction failed: {}", e.0),
            TuneError::Io(e) => write!(f, "output write failed: {e}"),
            TuneError::Serialize(e) => write!(f, "serialising output failed: {e}"),
        }
    }
}

impl std::error::Error for TuneError {}
