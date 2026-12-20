package chstore_test

import (
	"context"
	"testing"

	"github.com/google/uuid"

	"bn/internal/attemptrow"
	"bn/internal/outbox"
)

func truncateLedger(t *testing.T) {
	t.Helper()
	if _, err := rdb.ExecContext(context.Background(), "TRUNCATE TABLE bn.attempts_ledger"); err != nil {
		t.Fatalf("truncate: %v", err)
	}
}

func failRow(pk []byte, source string, bt, bp int16, bs, sc int, outcome int16) attemptrow.Row {
	return failRowJob(pk, source, bt, bp, bs, sc, outcome, uuid.New())
}

func failRowJob(pk []byte, source string, bt, bp int16, bs, sc int, outcome int16, job uuid.UUID) attemptrow.Row {
	return attemptrow.Row{
		Pubkey: pk, Source: source, BiasType: bt, BiasPosition: bp, BiasSize: bs,
		SignatureCount: sc, Curve: 1, Algo: 1, JobID: job,
		Outcome: outcome, CompletedAt: 1,
	}
}

func TestAttemptedMask(t *testing.T) {
	ctx := context.Background()
	truncateLedger(t)
	pk := []byte("pk-mask")

	attemptedFailure := failRow(pk, "bitcoin", 1, 1, 8, 10, 2)
	attemptedError := failRow(pk, "bitcoin", 1, 2, 6, 20, 3)
	otherSource := failRow(pk, "ethereum", 1, 1, 8, 10, 2)
	if err := store.InsertAttempts(ctx, []attemptrow.Row{attemptedFailure, attemptedError, otherSource}); err != nil {
		t.Fatalf("seed: %v", err)
	}

	cellFailure := outbox.Param{BiasType: 1, BiasPosition: 1, BiasSize: 8, SignatureCount: 10}
	cellError := outbox.Param{BiasType: 1, BiasPosition: 2, BiasSize: 6, SignatureCount: 20}
	cellFresh := outbox.Param{BiasType: 1, BiasPosition: 1, BiasSize: 8, SignatureCount: 11}
	cellNormalized := cellFailure
	cellNormalized.Normalized = true
	mask, err := store.AttemptedMask(ctx, pk, "bitcoin", []outbox.Param{cellFailure, cellError, cellFresh, cellNormalized})
	if err != nil {
		t.Fatalf("AttemptedMask: %v", err)
	}
	want := []bool{true, true, false, false}
	for i := range want {
		if mask[i] != want[i] {
			t.Errorf("mask[%d] = %v, want %v", i, mask[i], want[i])
		}
	}

	m2, err := store.AttemptedMask(ctx, pk, "ethereum", []outbox.Param{cellError})
	if err != nil {
		t.Fatalf("AttemptedMask(ethereum): %v", err)
	}
	if m2[0] {
		t.Errorf("ethereum mask[0] = true, want false (cellError only exists under bitcoin)")
	}

	if m, err := store.AttemptedMask(ctx, pk, "bitcoin", nil); err != nil || len(m) != 0 {
		t.Fatalf("AttemptedMask(nil) = %v, %v; want [] nil", m, err)
	}
}

func TestCellTallyByJobs(t *testing.T) {
	ctx := context.Background()
	truncateLedger(t)
	pk1, pk2, pk3 := []byte("pk-status-1"), []byte("pk-status-2"), []byte("pk-status-3")
	jobA, jobB, jobOther := uuid.New(), uuid.New(), uuid.New()

	rows := []attemptrow.Row{
		failRowJob(pk1, "bitcoin", 1, 1, 8, 10, 2, jobA),
		failRowJob(pk1, "bitcoin", 1, 1, 8, 10, 3, jobA),
		failRowJob(pk2, "bitcoin", 1, 2, 6, 20, 3, jobB),
		failRowJob(pk3, "bitcoin", 1, 1, 8, 10, 2, jobA),
		failRowJob(pk3, "bitcoin", 1, 1, 8, 10, 1, jobA),
		failRowJob(pk1, "bitcoin", 1, 3, 4, 30, 2, jobOther),
	}
	if err := store.InsertAttempts(ctx, rows); err != nil {
		t.Fatalf("seed: %v", err)
	}

	got, err := store.CellTallyByJobs(ctx, []uuid.UUID{jobA, jobB})
	if err != nil {
		t.Fatalf("CellTallyByJobs: %v", err)
	}
	type key struct {
		pk             string
		bt, bp, bs, sc int
		outcome        int
	}
	set := make(map[key]bool)
	for _, c := range got {
		set[key{string(c.Pubkey), int(c.BiasType), int(c.BiasPosition), int(c.BiasSize), int(c.SignatureCount), int(c.Outcome)}] = true
	}
	if !set[key{string(pk1), 1, 1, 8, 10, 2}] {
		t.Errorf("missing (pk1, 1/1/8/10, min-outcome=2); got %+v", got)
	}
	if !set[key{string(pk2), 1, 2, 6, 20, 3}] {
		t.Errorf("missing (pk2, 1/2/6/20, outcome=3); got %+v", got)
	}
	if !set[key{string(pk3), 1, 1, 8, 10, 1}] {
		t.Errorf("missing (pk3, 1/1/8/10, min-outcome=1 SUCCESS precedence); got %+v", got)
	}
	if len(got) != 3 {
		t.Errorf("got %d cells, want 3 (jobOther's cell must be excluded): %+v", len(got), got)
	}

	if c, err := store.CellTallyByJobs(ctx, nil); err != nil || len(c) != 0 {
		t.Fatalf("CellTallyByJobs(nil) = %v, %v; want [] nil", c, err)
	}
}

func TestTruncateAndCountAttempts(t *testing.T) {
	ctx := context.Background()
	truncateLedger(t)
	rows := []attemptrow.Row{
		failRow([]byte("pk-a"), "bitcoin", 1, 1, 8, 10, 2),
		failRow([]byte("pk-b"), "ethereum", 1, 2, 6, 20, 3),
	}
	if err := store.InsertAttempts(ctx, rows); err != nil {
		t.Fatalf("seed: %v", err)
	}
	n, err := store.CountAttempts(ctx)
	if err != nil {
		t.Fatalf("CountAttempts: %v", err)
	}
	if n != 2 {
		t.Errorf("CountAttempts = %d, want 2 before truncate", n)
	}
	if err := store.TruncateAttempts(ctx); err != nil {
		t.Fatalf("TruncateAttempts: %v", err)
	}
	if n, err := store.CountAttempts(ctx); err != nil || n != 0 {
		t.Fatalf("CountAttempts after truncate = %d, %v; want 0 nil", n, err)
	}
}

func TestResultedJobIDs(t *testing.T) {
	ctx := context.Background()
	truncateLedger(t)
	pk := []byte("pk-resulted")
	jFail, jErr, jNoRow, jNotAsked := uuid.New(), uuid.New(), uuid.New(), uuid.New()
	if err := store.InsertAttempts(ctx, []attemptrow.Row{
		failRowJob(pk, "bitcoin", 1, 1, 8, 10, 2, jFail),
		failRowJob(pk, "bitcoin", 1, 2, 6, 20, 3, jErr),
		failRowJob(pk, "bitcoin", 1, 1, 8, 12, 2, jNotAsked),
	}); err != nil {
		t.Fatalf("seed: %v", err)
	}

	got, err := store.ResultedJobIDs(ctx, []uuid.UUID{jFail, jErr, jNoRow})
	if err != nil {
		t.Fatalf("ResultedJobIDs: %v", err)
	}
	set := map[uuid.UUID]bool{}
	for _, id := range got {
		set[id] = true
	}
	if len(set) != 2 || !set[jFail] || !set[jErr] {
		t.Fatalf("resulted = %v, want exactly {jFail, jErr} (jNoRow has no ledger row; jNotAsked is outside the query set)", got)
	}
}
