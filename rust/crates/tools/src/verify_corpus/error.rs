use std::fmt;

use crate::error::TuneError;

#[derive(Debug)]
pub enum VerifyCorpusError {
    Io(String),
    InvalidArgs(String),
    Synth(TuneError),
    Json(String),
}

impl fmt::Display for VerifyCorpusError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(m) => write!(f, "io: {m}"),
            Self::InvalidArgs(m) => write!(f, "invalid args: {m}"),
            Self::Synth(e) => write!(f, "synth: {e}"),
            Self::Json(m) => write!(f, "json: {m}"),
        }
    }
}

impl std::error::Error for VerifyCorpusError {}

impl From<TuneError> for VerifyCorpusError {
    fn from(e: TuneError) -> Self {
        Self::Synth(e)
    }
}
