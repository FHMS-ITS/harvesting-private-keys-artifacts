package validate

import (
	"encoding/json"
	"fmt"

	"github.com/google/uuid"

	v1 "bn/schemas/gen/go/biased_nonces/v1"
)

type ValidatedResult struct {
	JobID uuid.UUID
}

type Error struct {
	Reason string
	err    error
}

func (e *Error) Error() string { return e.err.Error() }
func (e *Error) Unwrap() error { return e.err }

func verr(reason, format string, args ...any) *Error {
	return &Error{Reason: reason, err: fmt.Errorf(format, args...)}
}

func AttackJobResult(r *v1.AttackJobResult) (ValidatedResult, error) {
	if len(r.JobId) == 0 {
		return ValidatedResult{}, verr("missing_job_id", "result has empty job_id")
	}
	jobID, err := uuid.FromBytes(r.JobId)
	if err != nil {
		return ValidatedResult{}, verr("malformed_job_id", "result job_id %x: %v", r.JobId, err)
	}
	if len(r.Pubkey) == 0 {
		return ValidatedResult{}, verr("missing_pubkey", "result has empty pubkey")
	}
	if r.Curve == v1.Curve_CURVE_UNSPECIFIED {
		return ValidatedResult{}, verr("unspecified_curve", "result has unspecified curve")
	}
	if r.Algo == v1.Algo_ALGO_UNSPECIFIED {
		return ValidatedResult{}, verr("unspecified_algo", "result has unspecified algo")
	}
	if r.Source == "" {
		return ValidatedResult{}, verr("missing_source", "result has empty source")
	}
	if len(r.Attempts) == 0 {
		return ValidatedResult{}, verr("no_attempts", "result has no attempts")
	}
	for i, a := range r.Attempts {
		if err := checkAttemptParams(i, a); err != nil {
			return ValidatedResult{}, err
		}
		if err := checkOutcomePayload(i, a); err != nil {
			return ValidatedResult{}, err
		}
		if a.CompletedAtMs <= 0 {
			return ValidatedResult{}, verr("bad_completed_at", "attempt %d: completed_at_ms must be positive (got %d)", i, a.CompletedAtMs)
		}
		if a.Outcome != v1.Outcome_OUTCOME_ERROR && a.WindowsTried < 1 {
			return ValidatedResult{}, verr("bad_windows_tried",
				"attempt %d: a %s attempt must report windows_tried >= 1 (got %d)", i, a.Outcome, a.WindowsTried)
		}
	}
	if err := checkRecoverySignatures(r); err != nil {
		return ValidatedResult{}, err
	}
	if err := checkRecoveryOrientations(r); err != nil {
		return ValidatedResult{}, err
	}
	return ValidatedResult{JobID: jobID}, nil
}

func checkRecoveryOrientations(r *v1.AttackJobResult) error {
	if n := len(r.RecoveryOrientations); n > 0 && n != len(r.RecoverySignatures) {
		return verr("orientation_length_mismatch",
			"recovery_orientations has %d entries, want %d (parallel to recovery_signatures)",
			n, len(r.RecoverySignatures))
	}
	for _, a := range r.Attempts {
		if a.Outcome != v1.Outcome_OUTCOME_SUCCESS {
			continue
		}
		if a.ReconcileOrientation && len(r.RecoveryOrientations) == 0 {
			return verr("reconciled_missing_orientations",
				"reconciled SUCCESS carries no recovery_orientations (a dropped orientation mask would silently record a wrong as-is orientation)")
		}
		if r.WinningReduction == "" {
			return verr("missing_winning_reduction", "SUCCESS result carries no winning_reduction (unreplayable)")
		}
		if r.WinningReductionParams == "" {
			return verr("missing_winning_reduction_params",
				`SUCCESS result carries no winning_reduction_params (use "{}" for no params; "" means lost)`)
		}
		if !json.Valid([]byte(r.WinningReductionParams)) {
			return verr("invalid_winning_reduction_params",
				"SUCCESS result winning_reduction_params is not valid JSON (%q)", r.WinningReductionParams)
		}
		break
	}
	return nil
}

func checkAttemptParams(i int, a *v1.AttemptResult) error {
	if a.BiasType == v1.BiasType_BIAS_TYPE_UNSPECIFIED {
		return verr("unspecified_bias_type", "attempt %d: unspecified bias_type", i)
	}
	if a.BiasPosition != 1 && a.BiasPosition != 2 && a.BiasPosition <= 1000 {
		return verr("bad_bias_position", "attempt %d: bias_position %d is not prefix/suffix/offset", i, a.BiasPosition)
	}
	if a.BiasSize <= 0 {
		return verr("bad_bias_size", "attempt %d: bias_size must be positive (got %d)", i, a.BiasSize)
	}
	if a.SignatureCount <= 0 {
		return verr("bad_signature_count", "attempt %d: signature_count must be positive (got %d)", i, a.SignatureCount)
	}
	return nil
}

func checkRecoverySignatures(r *v1.AttackJobResult) error {
	hasSuccess := false
	for _, a := range r.Attempts {
		if a.Outcome == v1.Outcome_OUTCOME_SUCCESS {
			hasSuccess = true
			break
		}
	}
	switch {
	case hasSuccess && len(r.RecoverySignatures) == 0:
		return verr("missing_recovery_signatures", "SUCCESS result carries no recovery_signatures (lost provenance)")
	case !hasSuccess && len(r.RecoverySignatures) > 0:
		return verr("spurious_recovery_signatures", "non-SUCCESS result carries %d recovery_signatures (spurious provenance)", len(r.RecoverySignatures))
	}
	for i, ref := range r.RecoverySignatures {
		if len(ref.R) == 0 || len(ref.MsgHash) == 0 {
			return verr("malformed_recovery_signature", "recovery_signatures[%d]: r and msg_hash must be non-empty", i)
		}
	}
	return nil
}

func checkOutcomePayload(i int, a *v1.AttemptResult) error {
	switch a.Outcome {
	case v1.Outcome_OUTCOME_SUCCESS:
		key := a.GetRecoveredPrivateKey()
		if len(key) == 0 {
			return verr("empty_recovered_key", "attempt %d: SUCCESS requires non-empty recovered_private_key", i)
		}
		return nil
	case v1.Outcome_OUTCOME_FAILURE:
		if a.Payload != nil {
			return verr("failure_has_payload", "attempt %d: FAILURE must not carry a payload", i)
		}
		return nil
	case v1.Outcome_OUTCOME_ERROR:
		msg := a.GetErrorMessage()
		if msg == "" {
			return verr("empty_error_message", "attempt %d: ERROR requires non-empty error_message", i)
		}
		return nil
	default:
		return verr("unsupported_outcome", "attempt %d: unsupported or unspecified outcome %d", i, a.Outcome)
	}
}
