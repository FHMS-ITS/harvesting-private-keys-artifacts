use std::io;
use thiserror::Error;

pub const PROGRESS_VERSION: u32 = 1;

#[derive(Debug, Error)]
pub enum ProgressError {
    #[error("io {0}: {1}")]
    Io(String, io::Error),
    #[error("decode {0}")]
    Decode(String),
    #[error("unsupported progress.json version {0} (this binary writes v{1})")]
    UnsupportedVersion(u32, u32),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ResumeMode {
    Auto,
    None,
    Rebuild,
}

pub fn check_version(found: u32) -> Result<(), ProgressError> {
    if found != PROGRESS_VERSION {
        return Err(ProgressError::UnsupportedVersion(found, PROGRESS_VERSION));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn check_version_accepts_the_current_version() {
        assert!(check_version(PROGRESS_VERSION).is_ok());
    }

    #[test]
    fn check_version_rejects_a_foreign_version_loudly() {
        let err = check_version(99).expect_err("must reject");
        match err {
            ProgressError::UnsupportedVersion(found, expected) => {
                assert_eq!(found, 99);
                assert_eq!(expected, PROGRESS_VERSION);
            }
            other => panic!("wrong error: {other:?}"),
        }
    }

    #[test]
    fn resume_mode_variants_are_distinct() {
        assert_ne!(ResumeMode::Auto, ResumeMode::None);
        assert_ne!(ResumeMode::None, ResumeMode::Rebuild);
        assert_eq!(ResumeMode::Auto, ResumeMode::Auto);
    }
}
