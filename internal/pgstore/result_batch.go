package pgstore

import (
	"context"
	"fmt"

	"github.com/google/uuid"

	"bn/internal/attemptrow"
	v1 "bn/schemas/gen/go/biased_nonces/v1"
)

type ResultItem struct {
	JobID  uuid.UUID
	Result *v1.AttackJobResult
}

type BatchSummary struct {
	Transitions int
}

func FlattenResults(items []ResultItem) ([]attemptrow.Row, error) {
	var rows []attemptrow.Row
	for _, it := range items {
		r := it.Result
		if r.Source == "" {
			return nil, fmt.Errorf("pgstore: result %s requires non-empty source", it.JobID)
		}
		curveCode, err := curveSmallint(r.Curve)
		if err != nil {
			return nil, err
		}
		algoCode, err := algoSmallint(r.Algo)
		if err != nil {
			return nil, err
		}
		for i, att := range r.Attempts {
			row, err := buildAttemptRow(it, r, curveCode, algoCode, int64(att.GetWindowsTried()), att)
			if err != nil {
				return nil, fmt.Errorf("attempt %d: %w", i, err)
			}
			rows = append(rows, row)
		}
	}
	return rows, nil
}

func buildAttemptRow(it ResultItem, r *v1.AttackJobResult, curveCode, algoCode int16, reductions int64, att *v1.AttemptResult) (attemptrow.Row, error) {
	biasType, err := biasTypeSmallint(att.BiasType)
	if err != nil {
		return attemptrow.Row{}, err
	}
	outcome, err := outcomeSmallint(att.Outcome)
	if err != nil {
		return attemptrow.Row{}, err
	}
	row := attemptrow.Row{
		Pubkey:         r.Pubkey,
		Source:         r.Source,
		BiasType:       biasType,
		BiasPosition:   int16(att.BiasPosition),
		BiasSize:       int(att.BiasSize),
		SignatureCount: int(att.SignatureCount),
		Normalized:     att.Normalized,
		JobID:          it.JobID,
		Curve:          curveCode,
		Algo:           algoCode,
		Outcome:        outcome,
		WallTimeUs:     att.WallTimeUs,
		Reductions:     reductions,
		CompletedAt:    att.CompletedAtMs,
	}
	if att.Outcome == v1.Outcome_OUTCOME_ERROR {
		msg := att.GetErrorMessage()
		row.ErrMsg = &msg
	}
	return row, nil
}

func (s *Store) ApplyResultBatch(ctx context.Context, items []ResultItem) (BatchSummary, error) {
	var sum BatchSummary
	if !anySuccess(items) {
		return sum, nil
	}

	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return sum, fmt.Errorf("begin result batch tx: %w", err)
	}
	defer tx.Rollback(ctx)

	for _, it := range items {
		r := it.Result
		winning := firstSuccessAttempt(r.Attempts)
		if winning == nil {
			continue
		}
		recovered := winning.GetRecoveredPrivateKey()
		transitioned, err := applyResultSuccessTx(ctx, tx, r.Pubkey, recovered)
		if err != nil {
			return BatchSummary{}, err
		}
		if transitioned {
			sum.Transitions++
		}
		replay, err := buildHNPReplay(r, winning)
		if err != nil {
			return BatchSummary{}, fmt.Errorf("build hnp replay: %w", err)
		}
		if _, err := insertKeyBreakClassTx(ctx, tx, r.Pubkey, r.Source, ClassHNP, replay); err != nil {
			return BatchSummary{}, err
		}
	}

	if err := tx.Commit(ctx); err != nil {
		return BatchSummary{}, fmt.Errorf("commit result batch tx: %w", err)
	}
	return sum, nil
}

func anySuccess(items []ResultItem) bool {
	for _, it := range items {
		if firstSuccessAttempt(it.Result.Attempts) != nil {
			return true
		}
	}
	return false
}

func firstSuccessAttempt(attempts []*v1.AttemptResult) *v1.AttemptResult {
	for _, a := range attempts {
		if a.Outcome == v1.Outcome_OUTCOME_SUCCESS {
			return a
		}
	}
	return nil
}
