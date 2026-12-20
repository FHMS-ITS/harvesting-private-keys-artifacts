package pgstore_test

import (
	"testing"

	"github.com/google/uuid"

	"bn/internal/pgstore"
	v1 "bn/schemas/gen/go/biased_nonces/v1"
)

func flattenItem(pubkey []byte, source string, atts ...*v1.AttemptResult) pgstore.ResultItem {
	return pgstore.ResultItem{
		JobID: uuid.New(),
		Result: &v1.AttackJobResult{
			Pubkey: pubkey, Curve: v1.Curve_CURVE_SECP256K1, Algo: v1.Algo_ALGO_ECDSA,
			Source: source, Attempts: atts,
		},
	}
}

func TestFlattenResultsAllOutcomes(t *testing.T) {
	pk := testPubkeyBytes(6001)
	succ := zeroAttempt(10, v1.Outcome_OUTCOME_SUCCESS, 5, 100)
	succ.Payload = &v1.AttemptResult_RecoveredPrivateKey{RecoveredPrivateKey: testScalarBytes(6002)}
	fail := zeroAttempt(20, v1.Outcome_OUTCOME_FAILURE, 7, 200)
	errAtt := zeroAttempt(30, v1.Outcome_OUTCOME_ERROR, 9, 300)
	errAtt.Payload = &v1.AttemptResult_ErrorMessage{ErrorMessage: "boom"}

	rows, err := pgstore.FlattenResults([]pgstore.ResultItem{flattenItem(pk, "bitcoin", succ, fail, errAtt)})
	if err != nil {
		t.Fatalf("FlattenResults: %v", err)
	}
	if len(rows) != 3 {
		t.Fatalf("ledger rows = %d, want 3 (SUCCESS + FAILURE + ERROR all go to the ledger)", len(rows))
	}
	seen := map[int16]bool{}
	for _, r := range rows {
		seen[r.Outcome] = true
	}
	if !seen[1] || !seen[2] || !seen[3] {
		t.Errorf("ledger outcomes = %v, want SUCCESS(1), FAILURE(2) and ERROR(3)", seen)
	}
}

func TestFlattenResultsDoesNotFoldSuccessSameKey(t *testing.T) {
	pk := testPubkeyBytes(6003)
	a := zeroAttempt(10, v1.Outcome_OUTCOME_SUCCESS, 5, 100)
	a.Payload = &v1.AttemptResult_RecoveredPrivateKey{RecoveredPrivateKey: testScalarBytes(6004)}
	b := zeroAttempt(10, v1.Outcome_OUTCOME_SUCCESS, 8, 200)
	b.Payload = &v1.AttemptResult_RecoveredPrivateKey{RecoveredPrivateKey: testScalarBytes(6004)}

	rows, err := pgstore.FlattenResults([]pgstore.ResultItem{
		flattenItem(pk, "bitcoin", a), flattenItem(pk, "bitcoin", b),
	})
	if err != nil {
		t.Fatalf("FlattenResults: %v", err)
	}
	if len(rows) != 2 {
		t.Fatalf("ledger rows = %d, want 2 (un-folded; the ledger merges same-key rows)", len(rows))
	}
	for _, r := range rows {
		if r.Outcome != 1 {
			t.Errorf("outcome = %d, want 1 (SUCCESS)", r.Outcome)
		}
	}
}

func TestFlattenResultsMapsColumnsAndDiscriminatesPayload(t *testing.T) {
	pk := testPubkeyBytes(6006)
	succ := zeroAttempt(10, v1.Outcome_OUTCOME_SUCCESS, 5, 100)
	succ.Payload = &v1.AttemptResult_RecoveredPrivateKey{RecoveredPrivateKey: testScalarBytes(6007)}
	errAtt := zeroAttempt(20, v1.Outcome_OUTCOME_ERROR, 9, 300)
	errAtt.Payload = &v1.AttemptResult_ErrorMessage{ErrorMessage: "boom"}

	rows, err := pgstore.FlattenResults([]pgstore.ResultItem{flattenItem(pk, "bitcoin", succ, errAtt)})
	if err != nil {
		t.Fatalf("FlattenResults: %v", err)
	}
	sr := rows[0]
	if sr.Curve != 1 || sr.Algo != 1 || sr.Outcome != 1 || sr.BiasType != 1 {
		t.Errorf("success codes = curve %d algo %d outcome %d biasType %d, want 1/1/1/1", sr.Curve, sr.Algo, sr.Outcome, sr.BiasType)
	}
	if sr.ErrMsg != nil {
		t.Errorf("SUCCESS row carries an error message %v, want nil", sr.ErrMsg)
	}
	er := rows[1]
	if er.Outcome != 3 || er.ErrMsg == nil || *er.ErrMsg != "boom" {
		t.Errorf("error payload mis-discriminated: outcome=%d errMsg=%v", er.Outcome, er.ErrMsg)
	}
}

func TestFlattenResultsRejectsMalformed(t *testing.T) {
	pk := testPubkeyBytes(6008)
	bad := zeroAttempt(10, v1.Outcome_OUTCOME_FAILURE, 5, 100)
	bad.BiasType = v1.BiasType_BIAS_TYPE_UNSPECIFIED
	if _, err := pgstore.FlattenResults([]pgstore.ResultItem{flattenItem(pk, "bitcoin", bad)}); err == nil {
		t.Fatal("FlattenResults accepted a BiasType UNSPECIFIED attempt, want error")
	}

	ok := zeroAttempt(10, v1.Outcome_OUTCOME_FAILURE, 5, 100)
	if _, err := pgstore.FlattenResults([]pgstore.ResultItem{flattenItem(pk, "", ok)}); err == nil {
		t.Fatal("FlattenResults accepted an empty source, want error")
	}
}

func TestFlattenResultsWindowedReductions(t *testing.T) {
	pk := testPubkeyBytes(6009)
	fail := zeroAttempt(10, v1.Outcome_OUTCOME_FAILURE, 5, 100)
	fail.WindowsTried = 64
	windowed := pgstore.ResultItem{
		JobID: uuid.New(),
		Result: &v1.AttackJobResult{
			Pubkey: pk, Curve: v1.Curve_CURVE_SECP256K1, Algo: v1.Algo_ALGO_ECDSA,
			Source: "bitcoin", Attempts: []*v1.AttemptResult{fail},
		},
	}
	rows, err := pgstore.FlattenResults([]pgstore.ResultItem{windowed})
	if err != nil {
		t.Fatalf("FlattenResults: %v", err)
	}
	if len(rows) != 1 {
		t.Fatalf("rows = %d, want 1", len(rows))
	}
	if rows[0].Reductions != 64 {
		t.Errorf("reductions = %d, want 64 (= windows_tried)", rows[0].Reductions)
	}

	plain := flattenItem(pk, "bitcoin", zeroAttempt(20, v1.Outcome_OUTCOME_FAILURE, 5, 100))
	rows, err = pgstore.FlattenResults([]pgstore.ResultItem{plain})
	if err != nil {
		t.Fatalf("FlattenResults (plain): %v", err)
	}
	if rows[0].Reductions != 1 {
		t.Errorf("plain reductions = %d, want 1", rows[0].Reductions)
	}
}
