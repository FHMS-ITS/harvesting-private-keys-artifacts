use alloy_primitives::Address;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum VerifyError {
    #[error("address mismatch: derived={derived}, expected={expected}")]
    Mismatch { derived: Address, expected: Address },
}

pub fn verify_from(derived: Address, expected: Address) -> Result<(), VerifyError> {
    if derived == expected {
        Ok(())
    } else {
        Err(VerifyError::Mismatch { derived, expected })
    }
}

const EIP7702_MARKER: [u8; 3] = [0xef, 0x01, 0x00];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthVerifyOutcome {
    Match,
    OtherDelegation { observed_target: Address },
    NotApplied,
}

impl AuthVerifyOutcome {
    pub fn metric_label(self) -> &'static str {
        match self {
            AuthVerifyOutcome::Match => "auth7702_verified",
            AuthVerifyOutcome::NotApplied => "auth7702_not_applied",
            AuthVerifyOutcome::OtherDelegation { .. } => "auth7702_other_delegation",
        }
    }
}

pub fn classify_auth_code(code: &[u8], expected_target: Address) -> AuthVerifyOutcome {
    if code.len() != 23 || code[..3] != EIP7702_MARKER {
        return AuthVerifyOutcome::NotApplied;
    }
    let mut observed = [0u8; 20];
    observed.copy_from_slice(&code[3..]);
    let observed_target = Address::from(observed);
    if observed_target == expected_target {
        AuthVerifyOutcome::Match
    } else {
        AuthVerifyOutcome::OtherDelegation { observed_target }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn matching_addresses_pass() {
        let a = Address::repeat_byte(0xCD);
        assert!(verify_from(a, a).is_ok());
    }

    #[test]
    fn mismatched_addresses_error() {
        let derived = Address::repeat_byte(0x01);
        let expected = Address::repeat_byte(0x02);
        let err = verify_from(derived, expected).expect_err("mismatch must error");
        match err {
            VerifyError::Mismatch {
                derived: d,
                expected: e,
            } => {
                assert_eq!(d, derived);
                assert_eq!(e, expected);
            }
        }
    }

    #[test]
    fn auth_code_matches_expected_target() {
        let target = Address::repeat_byte(0xAB);
        let mut code = vec![0xef, 0x01, 0x00];
        code.extend_from_slice(target.as_slice());
        assert_eq!(classify_auth_code(&code, target), AuthVerifyOutcome::Match);
    }

    #[test]
    fn auth_code_carrying_other_target_is_other_delegation() {
        let extracted = Address::repeat_byte(0x11);
        let observed = Address::repeat_byte(0x22);
        let mut code = vec![0xef, 0x01, 0x00];
        code.extend_from_slice(observed.as_slice());
        match classify_auth_code(&code, extracted) {
            AuthVerifyOutcome::OtherDelegation { observed_target } => {
                assert_eq!(observed_target, observed);
            }
            other => panic!("expected OtherDelegation, got {other:?}"),
        }
    }

    #[test]
    fn auth_code_empty_is_not_applied() {
        let target = Address::repeat_byte(0xCD);
        assert_eq!(
            classify_auth_code(&[], target),
            AuthVerifyOutcome::NotApplied
        );
    }

    #[test]
    fn auth_code_non_7702_is_not_applied() {
        let target = Address::repeat_byte(0xEE);
        let code = vec![0x60, 0x80, 0x60, 0x40];
        assert_eq!(
            classify_auth_code(&code, target),
            AuthVerifyOutcome::NotApplied
        );
    }

    #[test]
    fn auth_code_truncated_marker_is_not_applied() {
        let target = Address::repeat_byte(0xEE);
        let truncated = vec![0xef, 0x01, 0x00, 0xAB];
        assert_eq!(
            classify_auth_code(&truncated, target),
            AuthVerifyOutcome::NotApplied
        );
    }

    #[test]
    fn outcome_metric_labels_are_stable_and_distinct() {
        let observed = Address::repeat_byte(0x22);
        assert_eq!(AuthVerifyOutcome::Match.metric_label(), "auth7702_verified");
        assert_eq!(
            AuthVerifyOutcome::NotApplied.metric_label(),
            "auth7702_not_applied"
        );
        assert_eq!(
            AuthVerifyOutcome::OtherDelegation {
                observed_target: observed
            }
            .metric_label(),
            "auth7702_other_delegation"
        );
        let labels = [
            AuthVerifyOutcome::Match.metric_label(),
            AuthVerifyOutcome::NotApplied.metric_label(),
            AuthVerifyOutcome::OtherDelegation {
                observed_target: observed,
            }
            .metric_label(),
        ];
        assert_eq!(
            labels
                .iter()
                .collect::<std::collections::HashSet<_>>()
                .len(),
            3,
            "outcome labels must be distinct — a collision mis-attributes dashboard counts"
        );
    }
}
