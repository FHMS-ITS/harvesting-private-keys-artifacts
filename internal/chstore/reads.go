package chstore

import (
	"context"
	"fmt"

	"github.com/google/uuid"

	"bn/internal/outbox"
)

type cellKey struct {
	biasType       int8
	biasPosition   int32
	biasSize       int32
	signatureCount int32
	normalized     bool
}

func paramCellKey(p outbox.Param) cellKey {
	return cellKey{
		biasType:       int8(p.BiasType),
		biasPosition:   int32(p.BiasPosition),
		biasSize:       int32(p.BiasSize),
		signatureCount: int32(p.SignatureCount),
		normalized:     p.Normalized,
	}
}

func (s *Store) AttemptedMask(ctx context.Context, pubkey []byte, source string, ps []outbox.Param) ([]bool, error) {
	mask := make([]bool, len(ps))
	if len(ps) == 0 {
		return mask, nil
	}
	rows, err := s.conn.Query(ctx, `
		SELECT DISTINCT bias_type, bias_position, bias_size, signature_count, normalized
		FROM bn.attempts_ledger
		WHERE pubkey = ? AND source = ?`, string(pubkey), source)
	if err != nil {
		return nil, fmt.Errorf("ledger attempted-cells probe (pubkey=%x source=%q): %w", pubkey, source, err)
	}
	defer rows.Close()
	seen := make(map[cellKey]struct{})
	for rows.Next() {
		var k cellKey
		if err := rows.Scan(&k.biasType, &k.biasPosition, &k.biasSize, &k.signatureCount, &k.normalized); err != nil {
			return nil, fmt.Errorf("scan ledger cell: %w", err)
		}
		seen[k] = struct{}{}
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate ledger cells: %w", err)
	}
	for i, p := range ps {
		if _, ok := seen[paramCellKey(p)]; ok {
			mask[i] = true
		}
	}
	return mask, nil
}

type CellTally struct {
	Pubkey         []byte
	BiasType       int16
	BiasPosition   int16
	BiasSize       int
	SignatureCount int
	Outcome        int16
}

func (s *Store) CellTallyByJobs(ctx context.Context, jobIDs []uuid.UUID) ([]CellTally, error) {
	if len(jobIDs) == 0 {
		return nil, nil
	}
	rows, err := s.conn.Query(ctx, `
		SELECT pubkey, bias_type, bias_position, bias_size, signature_count, min(outcome) AS outcome
		FROM bn.attempts_ledger
		WHERE job_id IN (?)
		GROUP BY pubkey, bias_type, bias_position, bias_size, signature_count`, jobIDs)
	if err != nil {
		return nil, fmt.Errorf("ledger cell tally by jobs: %w", err)
	}
	defer rows.Close()
	var out []CellTally
	for rows.Next() {
		var (
			pubkey             string
			biasType, outcome  int8
			biasPos            int32
			biasSize, sigCount int32
		)
		if err := rows.Scan(&pubkey, &biasType, &biasPos, &biasSize, &sigCount, &outcome); err != nil {
			return nil, fmt.Errorf("scan ledger cell outcome: %w", err)
		}
		out = append(out, CellTally{
			Pubkey:         []byte(pubkey),
			BiasType:       int16(biasType),
			BiasPosition:   int16(biasPos),
			BiasSize:       int(biasSize),
			SignatureCount: int(sigCount),
			Outcome:        int16(outcome),
		})
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate ledger cell outcomes: %w", err)
	}
	return out, nil
}

type CellOutcome struct {
	BiasType       int8
	BiasPosition   int32
	BiasSize       int32
	SignatureCount int32
	Normalized     bool
	Outcome        int8
	Rows           uint64
	LastError      *string
}

func (s *Store) CellOutcomes(ctx context.Context, pubkey []byte, source string) ([]CellOutcome, error) {
	rows, err := s.conn.Query(ctx, `
		SELECT bias_type, bias_position, bias_size, signature_count, normalized,
		       min(outcome), count(), anyLast(error_message)
		FROM bn.attempts_ledger
		WHERE pubkey = ? AND source = ?
		GROUP BY bias_type, bias_position, bias_size, signature_count, normalized`,
		string(pubkey), source)
	if err != nil {
		return nil, fmt.Errorf("ledger cell outcomes (pubkey=%x source=%q): %w", pubkey, source, err)
	}
	defer rows.Close()
	var out []CellOutcome
	for rows.Next() {
		var c CellOutcome
		if err := rows.Scan(&c.BiasType, &c.BiasPosition, &c.BiasSize, &c.SignatureCount,
			&c.Normalized, &c.Outcome, &c.Rows, &c.LastError); err != nil {
			return nil, fmt.Errorf("scan ledger cell outcome: %w", err)
		}
		out = append(out, c)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate ledger cell outcomes: %w", err)
	}
	return out, nil
}

func (s *Store) ResultedJobIDs(ctx context.Context, jobIDs []uuid.UUID) ([]uuid.UUID, error) {
	if len(jobIDs) == 0 {
		return nil, nil
	}
	rows, err := s.conn.Query(ctx,
		`SELECT DISTINCT job_id FROM bn.attempts_ledger WHERE job_id IN (?)`, jobIDs)
	if err != nil {
		return nil, fmt.Errorf("ledger resulted job ids: %w", err)
	}
	defer rows.Close()
	var out []uuid.UUID
	for rows.Next() {
		var id uuid.UUID
		if err := rows.Scan(&id); err != nil {
			return nil, fmt.Errorf("scan ledger job id: %w", err)
		}
		out = append(out, id)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate ledger job ids: %w", err)
	}
	return out, nil
}

func (s *Store) CountAttempts(ctx context.Context) (int64, error) {
	var n uint64
	if err := s.conn.QueryRow(ctx, "SELECT count() FROM bn.attempts_ledger").Scan(&n); err != nil {
		return 0, fmt.Errorf("count attempts_ledger: %w", err)
	}
	return int64(n), nil
}

func (s *Store) TruncateAttempts(ctx context.Context) error {
	if err := s.conn.Exec(ctx, "TRUNCATE TABLE bn.attempts_ledger"); err != nil {
		return fmt.Errorf("truncate attempts_ledger: %w", err)
	}
	return nil
}
