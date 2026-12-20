package pgstore_test

import (
	"bytes"
	"context"
	"testing"

	"github.com/google/uuid"

	"bn/internal/pgstore"
	v1 "bn/schemas/gen/go/biased_nonces/v1"
)

func failureItem(jobID uuid.UUID, pubkey []byte, biasSize int, completedAtMs int64) pgstore.ResultItem {
	return pgstore.ResultItem{
		JobID: jobID,
		Result: &v1.AttackJobResult{
			Pubkey:   pubkey,
			Curve:    v1.Curve_CURVE_SECP256K1,
			Algo:     v1.Algo_ALGO_ECDSA,
			Source:   testSource,
			Attempts: []*v1.AttemptResult{zeroAttempt(biasSize, v1.Outcome_OUTCOME_FAILURE, 5, completedAtMs)},
		},
	}
}

func successResult(pubkey []byte, source string, recovered []byte, sigs []*v1.SignatureRef) *v1.AttackJobResult {
	att := zeroAttempt(128, v1.Outcome_OUTCOME_SUCCESS, 1, 1)
	att.Payload = &v1.AttemptResult_RecoveredPrivateKey{RecoveredPrivateKey: recovered}
	return &v1.AttackJobResult{
		Pubkey:                 pubkey,
		Curve:                  v1.Curve_CURVE_SECP256K1,
		Algo:                   v1.Algo_ALGO_ECDSA,
		Source:                 source,
		Attempts:               []*v1.AttemptResult{att},
		RecoverySignatures:     sigs,
		WinningReduction:       "flatter",
		WinningReductionParams: "{}",
	}
}

func applyResult(t *testing.T, s *pgstore.Store, jobID uuid.UUID, r *v1.AttackJobResult) pgstore.BatchSummary {
	t.Helper()
	sum, err := s.ApplyResultBatch(context.Background(), []pgstore.ResultItem{{JobID: jobID, Result: r}})
	if err != nil {
		t.Fatalf("ApplyResultBatch: %v", err)
	}
	return sum
}

func TestApplyResultBatchSingleFailure(t *testing.T) {
	reset(t)
	s := newBareStore()
	ctx := context.Background()
	pubkey := testPubkeyBytes(5001)
	jobID := uuid.New()

	sum, err := s.ApplyResultBatch(ctx, []pgstore.ResultItem{
		failureItem(jobID, pubkey, 128, 1_700_000_000_001),
	})
	if err != nil {
		t.Fatalf("ApplyResultBatch: %v", err)
	}
	if sum.Transitions != 0 {
		t.Errorf("Transitions = %d, want 0 (no success)", sum.Transitions)
	}
}

func successItem(jobID uuid.UUID, pubkey []byte, biasSize int, recovered []byte, completedAtMs int64) pgstore.ResultItem {
	att := zeroAttempt(biasSize, v1.Outcome_OUTCOME_SUCCESS, 7, completedAtMs)
	att.Payload = &v1.AttemptResult_RecoveredPrivateKey{RecoveredPrivateKey: recovered}
	return pgstore.ResultItem{
		JobID: jobID,
		Result: &v1.AttackJobResult{
			Pubkey:                 pubkey,
			Curve:                  v1.Curve_CURVE_SECP256K1,
			Algo:                   v1.Algo_ALGO_ECDSA,
			Source:                 testSource,
			Attempts:               []*v1.AttemptResult{att},
			RecoverySignatures:     []*v1.SignatureRef{{R: testScalarBytes(8001), MsgHash: testScalarBytes(8002)}},
			WinningReduction:       "flatter",
			WinningReductionParams: "{}",
		},
	}
}

func seedActiveKeyAt(t *testing.T, pubkey []byte, sigCount int) {
	t.Helper()
	if _, err := pool.Exec(context.Background(),
		`INSERT INTO bn.pubkeys (pubkey, curve, algo) VALUES ($1,1,1)
		 ON CONFLICT (pubkey) DO NOTHING`, pubkey); err != nil {
		t.Fatalf("seed pubkey: %v", err)
	}
	if _, err := pool.Exec(context.Background(),
		`INSERT INTO bn.keys (pubkey, source, curve, algo, signature_count, last_scheduled_signature_count, status)
		 VALUES ($1,$2,1,1,$3::int,$3::int,1)`, pubkey, testSource, sigCount); err != nil {
		t.Fatalf("seed active key: %v", err)
	}
}

func keyBreakClassCountFor(t *testing.T, pubkey []byte) int {
	t.Helper()
	var n int
	if err := pool.QueryRow(context.Background(),
		"SELECT count(*) FROM bn.key_break_class WHERE pubkey=$1", pubkey).Scan(&n); err != nil {
		t.Fatalf("keyBreakClassCountFor: %v", err)
	}
	return n
}

func TestApplyResultSuccessReEnqueuesReuseGroups(t *testing.T) {
	reset(t)
	s := newBareStore()
	ctx := context.Background()
	pubkey := testPubkeyBytes(5301)
	seedActiveKeyAt(t, pubkey, 128)
	rGroup := make([]byte, 32)
	rGroup[0], rGroup[31] = 0x4D, 0x02
	if _, err := pool.Exec(ctx,
		`INSERT INTO bn.cross_key_member (pubkey, curve, r) VALUES ($1, 1, $2)`,
		pubkey, rGroup); err != nil {
		t.Fatalf("seed cross_key_member: %v", err)
	}

	sum := applyResult(t, s, uuid.New(), successResult(pubkey, testSource,
		testScalarBytes(9001), []*v1.SignatureRef{{R: testScalarBytes(9002), MsgHash: testScalarBytes(9003)}}))
	if sum.Transitions != 1 {
		t.Fatalf("Transitions = %d, want 1 (ACTIVE→BROKEN)", sum.Transitions)
	}

	rows := pendingReuseRows(t)
	if len(rows) != 1 || !bytes.Equal(rows[0], rGroup) {
		t.Fatalf("pending_reuse = %x, want exactly [%x] (HNP-broken key's group re-enqueued)", rows, rGroup)
	}
}

func TestApplyResultBatchMultipleFailures(t *testing.T) {
	reset(t)
	s := newBareStore()
	ctx := context.Background()

	var items []pgstore.ResultItem
	pubkeys := [][]byte{testPubkeyBytes(5201), testPubkeyBytes(5202), testPubkeyBytes(5203)}
	for i, pk := range pubkeys {
		items = append(items, failureItem(uuid.New(), pk, 128, int64(1_700_000_000_000+i)))
	}

	sum, err := s.ApplyResultBatch(ctx, items)
	if err != nil {
		t.Fatalf("ApplyResultBatch: %v", err)
	}
	if sum.Transitions != 0 {
		t.Errorf("Transitions = %d, want 0", sum.Transitions)
	}
}

func TestApplyResultBatchSuccessTransitionsAndRecords(t *testing.T) {
	reset(t)
	s := newBareStore()
	ctx := context.Background()
	winner := testPubkeyBytes(5301)
	loser := testPubkeyBytes(5302)
	seedActiveKeyAt(t, winner, 5)
	jobWin, jobLose := uuid.New(), uuid.New()
	recovered := testScalarBytes(5310)

	sum, err := s.ApplyResultBatch(ctx, []pgstore.ResultItem{
		successItem(jobWin, winner, 128, recovered, 1_700_000_000_500),
		failureItem(jobLose, loser, 128, 1_700_000_000_500),
	})
	if err != nil {
		t.Fatalf("ApplyResultBatch: %v", err)
	}
	if sum.Transitions != 1 {
		t.Errorf("Transitions = %d, want 1", sum.Transitions)
	}
	_, _, status, gotRecovered := keyRow(t, winner)
	if status != 2 {
		t.Errorf("winner status = %d, want 2 (BROKEN)", status)
	}
	if string(gotRecovered) != string(recovered) {
		t.Errorf("winner recovered = %x, want %x", gotRecovered, recovered)
	}
	if n := keyBreakClassCountFor(t, winner); n != 1 {
		t.Errorf("winner key_break_class rows = %d, want 1 (ClassHNP)", n)
	}
}

func TestApplyResultBatchTwoSuccessSamePubkeyTransitionsOnce(t *testing.T) {
	reset(t)
	s := newBareStore()
	ctx := context.Background()
	pubkey := testPubkeyBytes(5401)
	seedActiveKeyAt(t, pubkey, 5)
	jobA, jobB := uuid.New(), uuid.New()
	firstKey := testScalarBytes(5410)

	sum, err := s.ApplyResultBatch(ctx, []pgstore.ResultItem{
		successItem(jobA, pubkey, 100, firstKey, 1_700_000_000_100),
		successItem(jobB, pubkey, 200, testScalarBytes(5411), 1_700_000_000_200),
	})
	if err != nil {
		t.Fatalf("ApplyResultBatch: %v", err)
	}
	if sum.Transitions != 1 {
		t.Errorf("Transitions = %d, want 1 (first-write-wins)", sum.Transitions)
	}
	_, _, status, gotRecovered := keyRow(t, pubkey)
	if status != 2 {
		t.Errorf("status = %d, want 2 (BROKEN)", status)
	}
	if string(gotRecovered) != string(firstKey) {
		t.Errorf("recovered = %x, want %x (first SUCCESS wins)", gotRecovered, firstKey)
	}
}

func TestApplyResultBatchIdempotentOnReplay(t *testing.T) {
	reset(t)
	s := newBareStore()
	ctx := context.Background()
	pubkey := testPubkeyBytes(5501)
	seedActiveKeyAt(t, pubkey, 5)
	jobID := uuid.New()
	recovered := testScalarBytes(5510)
	batch := []pgstore.ResultItem{successItem(jobID, pubkey, 128, recovered, 1_700_000_000_100)}

	sum1, err := s.ApplyResultBatch(ctx, batch)
	if err != nil {
		t.Fatalf("first ApplyResultBatch: %v", err)
	}
	if sum1.Transitions != 1 {
		t.Fatalf("first run Transitions = %d, want 1", sum1.Transitions)
	}
	sum2, err := s.ApplyResultBatch(ctx, batch)
	if err != nil {
		t.Fatalf("replay ApplyResultBatch: %v", err)
	}
	if sum2.Transitions != 0 {
		t.Errorf("replay Transitions = %d, want 0 (already broken)", sum2.Transitions)
	}
	if n := keyBreakClassCountFor(t, pubkey); n != 1 {
		t.Errorf("key_break_class after replay = %d, want 1 (ON CONFLICT DO NOTHING)", n)
	}
	if _, _, status, _ := keyRow(t, pubkey); status != 2 {
		t.Errorf("status after replay = %d, want 2 (BROKEN)", status)
	}
}

func TestApplyResultBatchRollsBackOpenedTxOnMidBatchReplayError(t *testing.T) {
	reset(t)
	s := newBareStore()
	ctx := context.Background()
	winner := testPubkeyBytes(5702)
	seedActiveKeyAt(t, winner, 5)

	badSuccess := successItem(uuid.New(), winner, 128, testScalarBytes(5710), 1_700_000_000_001)
	badSuccess.Result.WinningReductionParams = "{not-json"

	_, err := s.ApplyResultBatch(ctx, []pgstore.ResultItem{badSuccess})
	if err == nil {
		t.Fatal("ApplyResultBatch: expected a mid-tx error from the malformed replay params, got nil")
	}
	if _, _, status, _ := keyRow(t, winner); status != 1 {
		t.Errorf("winner status = %d, want 1 (ACTIVE — transition rolled back)", status)
	}
	if n := keyBreakClassCountFor(t, winner); n != 0 {
		t.Errorf("winner key_break_class = %d, want 0 (rolled back)", n)
	}
}
