use std::fmt;

use crate::error::TuneError;

#[derive(Debug)]
pub enum MeasureError {
    UnknownCurve(String),
    Config(String),
    Tune(TuneError),
    Solve(String),
    Io(String),
    ManifestMismatch(String),
    MissingCell(String),
    DuplicateCell(String),
    MissingOverhead(u32),
    ChildProcessFailed { index: usize, code: Option<i32> },
    UnknownCell(String),
}

impl fmt::Display for MeasureError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            MeasureError::UnknownCurve(s) => write!(f, "unknown curve {s:?}"),
            MeasureError::Config(s) => write!(f, "attack-params config: {s}"),
            MeasureError::Tune(e) => write!(f, "synth/reduction: {e}"),
            MeasureError::Solve(s) => {
                write!(f, "production solve failed (invalid measurement): {s}")
            }
            MeasureError::Io(s) => write!(f, "io: {s}"),
            MeasureError::ManifestMismatch(s) => {
                write!(f, "checkpoint manifest mismatch (resume aborted): {s}")
            }
            MeasureError::MissingCell(c) => {
                write!(
                    f,
                    "finalize: cell [{c}] missing from every shard checkpoint"
                )
            }
            MeasureError::DuplicateCell(c) => {
                write!(
                    f,
                    "finalize: duplicate/unexpected cell [{c}] in shard checkpoints"
                )
            }
            MeasureError::MissingOverhead(s) => {
                write!(f, "finalize: per-job overhead snapshot size {s} missing")
            }
            MeasureError::ChildProcessFailed { index, code } => match code {
                Some(c) => write!(f, "shard {index} (child process) exited with code {c}"),
                None => write!(f, "shard {index} (child process) was killed by a signal"),
            },
            MeasureError::UnknownCell(c) => {
                write!(
                    f,
                    "miss-list cell [{c}] is not in the config's measurement set"
                )
            }
        }
    }
}

impl std::error::Error for MeasureError {}

impl From<TuneError> for MeasureError {
    fn from(e: TuneError) -> Self {
        MeasureError::Tune(e)
    }
}
