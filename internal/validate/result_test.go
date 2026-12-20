package validate

import (
	"strings"
	"testing"

	"github.com/google/uuid"
	"google.golang.org/protobuf/proto"

	v1 "bn/schemas/gen/go/biased_nonces/v1"
)

func mustJobID(s string) []byte {
	u := uuid.MustParse(s)
	return u[:]
}

func validResult() *v1.AttackJobResult {
	return &v1.AttackJobResult{
		JobId:  mustJobID("0e3a3f57-6c1b-4c25-9a31-30d8b9e98a01"),
		Pubkey: []byte("compressed-pubkey"),
		Curve:  v1.Curve_CURVE_SECP256K1,
		Algo:   v1.Algo_ALGO_ECDSA,
		Source: "test",
		Attempts: []*v1.AttemptResult{
			{
				BiasType:       v1.BiasType_BIAS_TYPE_ZERO,
				BiasPosition:   1,
				BiasSize:       4,
				SignatureCount: 100,
				Normalized:     false,
				Outcome:        v1.Outcome_OUTCOME_SUCCESS,
				WallTimeUs:     100,
				CompletedAtMs:  1_700_000_000_001,
				WindowsTried:   3,
				WinningOffset:  2,
				Payload:        &v1.AttemptResult_RecoveredPrivateKey{RecoveredPrivateKey: []byte("alpha")},
			},
			{
				BiasType:       v1.BiasType_BIAS_TYPE_COMMON,
				BiasPosition:   2,
				BiasSize:       6,
				SignatureCount: 150,
				Normalized:     true,
				Outcome:        v1.Outcome_OUTCOME_FAILURE,
				WallTimeUs:     200,
				CompletedAtMs:  1_700_000_000_002,
				WindowsTried:   1,
			},
		},
		RecoverySignatures: []*v1.SignatureRef{
			{R: testScalarBytes(4040), MsgHash: testScalarBytes(4041)},
		},
		WinningReduction:       "flatter",
		WinningReductionParams: "{}",
	}
}

func TestAttackJobResultAcceptsValid(t *testing.T) {
	got, err := AttackJobResult(validResult())
	if err != nil {
		t.Fatalf("AttackJobResult rejected a valid result: %v", err)
	}
	if got.JobID.String() != "0e3a3f57-6c1b-4c25-9a31-30d8b9e98a01" {
		t.Errorf("JobID = %s, want 0e3a3f57-…", got.JobID)
	}
}

func TestAttackJobResultRejects(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(*v1.AttackJobResult)
	}{
		{"empty job_id", func(r *v1.AttackJobResult) { r.JobId = nil }},
		{"non-UUID job_id", func(r *v1.AttackJobResult) { r.JobId = []byte("not-16-bytes") }},
		{"ran attempt with zero windows_tried", func(r *v1.AttackJobResult) { r.Attempts[1].WindowsTried = 0 }},
		{"empty pubkey", func(r *v1.AttackJobResult) { r.Pubkey = nil }},
		{"unspecified curve", func(r *v1.AttackJobResult) { r.Curve = v1.Curve_CURVE_UNSPECIFIED }},
		{"unspecified algo", func(r *v1.AttackJobResult) { r.Algo = v1.Algo_ALGO_UNSPECIFIED }},
		{"empty source", func(r *v1.AttackJobResult) { r.Source = "" }},
		{"empty attempts", func(r *v1.AttackJobResult) { r.Attempts = nil }},
		{"unspecified bias_type", func(r *v1.AttackJobResult) { r.Attempts[0].BiasType = v1.BiasType_BIAS_TYPE_UNSPECIFIED }},
		{"bias_position not prefix/suffix/offset", func(r *v1.AttackJobResult) { r.Attempts[0].BiasPosition = 3 }},
		{"zero bias_position", func(r *v1.AttackJobResult) { r.Attempts[0].BiasPosition = 0 }},
		{"zero bias_size", func(r *v1.AttackJobResult) { r.Attempts[0].BiasSize = 0 }},
		{"negative bias_size", func(r *v1.AttackJobResult) { r.Attempts[0].BiasSize = -1 }},
		{"zero signature_count", func(r *v1.AttackJobResult) { r.Attempts[0].SignatureCount = 0 }},
		{"negative signature_count", func(r *v1.AttackJobResult) { r.Attempts[0].SignatureCount = -1 }},
		{"unspecified outcome", func(r *v1.AttackJobResult) { r.Attempts[0].Outcome = v1.Outcome_OUTCOME_UNSPECIFIED }},
		{"zero completed_at_ms", func(r *v1.AttackJobResult) { r.Attempts[0].CompletedAtMs = 0 }},
		{"negative completed_at_ms", func(r *v1.AttackJobResult) { r.Attempts[0].CompletedAtMs = -1 }},
		{"SUCCESS with empty recovered_private_key", func(r *v1.AttackJobResult) {
			r.Attempts[0].Payload = &v1.AttemptResult_RecoveredPrivateKey{RecoveredPrivateKey: nil}
		}},
		{"SUCCESS with missing payload", func(r *v1.AttackJobResult) {
			r.Attempts[0].Payload = nil
		}},
		{"ERROR with empty error_message", func(r *v1.AttackJobResult) {
			r.Attempts[0].Outcome = v1.Outcome_OUTCOME_ERROR
			r.Attempts[0].Payload = &v1.AttemptResult_ErrorMessage{ErrorMessage: ""}
		}},
		{"ERROR with missing payload", func(r *v1.AttackJobResult) {
			r.Attempts[0].Outcome = v1.Outcome_OUTCOME_ERROR
			r.Attempts[0].Payload = nil
		}},
		{"FAILURE carrying a recovered_private_key", func(r *v1.AttackJobResult) {
			r.Attempts[1].Payload = &v1.AttemptResult_RecoveredPrivateKey{RecoveredPrivateKey: []byte("x")}
		}},
		{"FAILURE carrying an error_message", func(r *v1.AttackJobResult) {
			r.Attempts[1].Payload = &v1.AttemptResult_ErrorMessage{ErrorMessage: "x"}
		}},
		{"SUCCESS without recovery_signatures", func(r *v1.AttackJobResult) {
			r.RecoverySignatures = nil
		}},
		{"non-SUCCESS carrying recovery_signatures", func(r *v1.AttackJobResult) {
			r.Attempts[0].Outcome = v1.Outcome_OUTCOME_FAILURE
			r.Attempts[0].Payload = nil
		}},
		{"recovery_signatures ref with empty r", func(r *v1.AttackJobResult) {
			r.RecoverySignatures[0].R = nil
		}},
		{"recovery_signatures ref with empty msg_hash", func(r *v1.AttackJobResult) {
			r.RecoverySignatures[0].MsgHash = nil
		}},
		{"recovery_orientations length mismatch", func(r *v1.AttackJobResult) {
			r.RecoveryOrientations = []bool{true, false}
		}},
		{"reconciled SUCCESS without orientations", func(r *v1.AttackJobResult) {
			r.Attempts[0].ReconcileOrientation = true
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := proto.Clone(validResult()).(*v1.AttackJobResult)
			tc.mutate(r)
			got, err := AttackJobResult(r)
			if err == nil {
				t.Fatalf("expected rejection")
			}
			if got.JobID != uuid.Nil {
				t.Fatalf("error path returned non-zero ValidatedResult: %+v", got)
			}
		})
	}
}

func TestAttackJobResultAcceptsReconciledOrientations(t *testing.T) {
	r := validResult()
	r.Attempts[0].ReconcileOrientation = true
	r.RecoveryOrientations = []bool{true}
	if _, err := AttackJobResult(r); err != nil {
		t.Fatalf("rejected a valid reconciled result: %v", err)
	}
}

func TestAttackJobResultAcceptsErrorWithZeroWindowsTried(t *testing.T) {
	r := validResult()
	r.Attempts[1].Outcome = v1.Outcome_OUTCOME_ERROR
	r.Attempts[1].Payload = &v1.AttemptResult_ErrorMessage{ErrorMessage: "pubkey decode failed"}
	r.Attempts[1].WindowsTried = 0
	if _, err := AttackJobResult(r); err != nil {
		t.Fatalf("rejected a valid ERROR attempt with windows_tried=0: %v", err)
	}
}

func TestAttackJobResultErrorCarriesAttemptIndex(t *testing.T) {
	r := validResult()
	r.Attempts[1].Payload = &v1.AttemptResult_ErrorMessage{ErrorMessage: "leaked"}
	_, err := AttackJobResult(r)
	if err == nil {
		t.Fatal("expected rejection")
	}
	if !strings.Contains(err.Error(), "attempt 1") {
		t.Fatalf("error does not name the failing attempt index: %v", err)
	}
}
