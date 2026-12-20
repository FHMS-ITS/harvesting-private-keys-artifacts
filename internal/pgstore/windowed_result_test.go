package pgstore_test

import (
	"context"
	"testing"

	"github.com/google/uuid"

	"bn/internal/pgstore"
	v1 "bn/schemas/gen/go/biased_nonces/v1"
)

func replayWindowOffset(t *testing.T, pubkey []byte) int64 {
	t.Helper()
	var off int64
	if err := pool.QueryRow(context.Background(),
		`SELECT (replay->>'window_offset')::bigint FROM bn.key_break_class WHERE pubkey=$1 AND class=1`,
		pubkey).Scan(&off); err != nil {
		t.Fatalf("replayWindowOffset: %v", err)
	}
	return off
}

func windowedItem(jobID uuid.UUID, pubkey []byte, biasSize int, windowsTried, winningOffset int32, outcome v1.Outcome, wall, completedAt int64) pgstore.ResultItem {
	att := zeroAttempt(biasSize, outcome, wall, completedAt)
	att.WindowsTried = windowsTried
	var recSigs []*v1.SignatureRef
	if outcome == v1.Outcome_OUTCOME_SUCCESS {
		att.WinningOffset = uint32(winningOffset)
		att.Payload = &v1.AttemptResult_RecoveredPrivateKey{RecoveredPrivateKey: testScalarBytes(9001)}
		recSigs = []*v1.SignatureRef{{R: testScalarBytes(9002), MsgHash: testScalarBytes(9003)}}
	}
	return pgstore.ResultItem{
		JobID: jobID,
		Result: &v1.AttackJobResult{
			Pubkey:                 pubkey,
			Curve:                  v1.Curve_CURVE_SECP256K1,
			Algo:                   v1.Algo_ALGO_ECDSA,
			Source:                 testSource,
			Attempts:               []*v1.AttemptResult{att},
			RecoverySignatures:     recSigs,
			WinningReduction:       "flatter",
			WinningReductionParams: "{}",
		},
	}
}

func TestApplyResultBatchWindowedSuccessRecordsReplayOffset(t *testing.T) {
	reset(t)
	s := newBareStore()
	ctx := context.Background()
	pubkey := testPubkeyBytes(9101)
	seedActiveKeyAt(t, pubkey, 100)

	const biasSize = 8
	sum, err := s.ApplyResultBatch(ctx, []pgstore.ResultItem{
		windowedItem(uuid.New(), pubkey, biasSize, 5, 4, v1.Outcome_OUTCOME_SUCCESS, 12345, 1_700_000_000_001),
	})
	if err != nil {
		t.Fatalf("ApplyResultBatch: %v", err)
	}
	if sum.Transitions != 1 {
		t.Errorf("Transitions = %d, want 1 (a windowed recovery transitions the key)", sum.Transitions)
	}
	if n := keyBreakClassCountFor(t, pubkey); n != 1 {
		t.Errorf("bn.key_break_class rows = %d, want 1 (ClassHNP)", n)
	}
	if off := replayWindowOffset(t, pubkey); off != 4 {
		t.Errorf("replay window_offset = %d, want 4 (the winning window)", off)
	}
}

func TestApplyResultBatchPlainSuccessReplayOffsetZero(t *testing.T) {
	reset(t)
	s := newBareStore()
	ctx := context.Background()
	pkWin := testPubkeyBytes(9402)
	seedActiveKeyAt(t, pkWin, 5)
	if _, err := s.ApplyResultBatch(ctx, []pgstore.ResultItem{successItem(uuid.New(), pkWin, 8, testScalarBytes(9410), 1_700_000_000_002)}); err != nil {
		t.Fatalf("plain success: %v", err)
	}
	if off := replayWindowOffset(t, pkWin); off != 0 {
		t.Errorf("plain success replay window_offset = %d, want 0", off)
	}
}
