package pgstore

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/jackc/pgx/v5"

	"bn/internal/outbox"
	"bn/internal/window"
	v1 "bn/schemas/gen/go/biased_nonces/v1"
)

func backfillKeysQuery(curve v1.Curve, algo v1.Algo, source string, afterKeyID int64, pubkeys [][]byte) (sql string, args []any) {
	args = []any{statusActive, int16(curve), int16(algo), source, afterKeyID}
	outer := ""
	if len(pubkeys) > 0 {
		args = append(args, pubkeys)
		outer = fmt.Sprintf(" AND p.pubkey = ANY($%d)", len(args))
	}
	sql = `SELECT p.pubkey, p.key_id, k.signature_count
	       FROM bn.pubkeys p
	       JOIN LATERAL (
	         SELECT k.signature_count
	         FROM bn.keys k
	         WHERE k.pubkey = p.pubkey AND k.source = $4 AND k.status = $1
	           AND k.signature_count >= 1 AND k.curve = $2 AND k.algo = $3
	       ) k ON true
	       WHERE p.curve = $2 AND p.algo = $3 AND p.key_id > $5` + outer
	return sql, args
}

func (s *Store) ListBackfillKeys(ctx context.Context, curve v1.Curve, algo v1.Algo, source string, afterKeyID int64, limit int, pubkeys [][]byte) ([]KeyTarget, error) {
	if source == "" {
		return nil, fmt.Errorf("list schedule keys: source is required")
	}
	sql, args := backfillKeysQuery(curve, algo, source, afterKeyID, pubkeys)
	sql += `
	        ORDER BY p.key_id ASC`
	if limit > 0 {
		args = append(args, limit)
		sql += fmt.Sprintf(" LIMIT $%d", len(args))
	}
	rows, err := s.pool.Query(ctx, sql, append([]any{pgx.QueryExecModeExec}, args...)...)
	if err != nil {
		return nil, fmt.Errorf("list schedule keys (curve=%d algo=%d source=%q): %w", curve, algo, source, err)
	}
	defer rows.Close()
	var out []KeyTarget
	for rows.Next() {
		var kt KeyTarget
		if err := rows.Scan(&kt.Pubkey, &kt.KeyID, &kt.SignatureCount); err != nil {
			return nil, fmt.Errorf("scan schedule key: %w", err)
		}
		out = append(out, kt)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate schedule keys: %w", err)
	}
	return out, nil
}

func (s *Store) EstimateBackfillKeys(ctx context.Context, curve v1.Curve, algo v1.Algo, source string, afterKeyID int64, pubkeys [][]byte) (int64, error) {
	if source == "" {
		return 0, fmt.Errorf("estimate schedule keys: source is required")
	}
	body, args := backfillKeysQuery(curve, algo, source, afterKeyID, pubkeys)
	sql := `EXPLAIN (FORMAT JSON) ` + body
	var raw []byte
	if err := s.pool.QueryRow(ctx, sql, append([]any{pgx.QueryExecModeExec}, args...)...).Scan(&raw); err != nil {
		return 0, fmt.Errorf("estimate schedule keys (curve=%d algo=%d source=%q): %w", curve, algo, source, err)
	}
	var plan []struct {
		Plan struct {
			Rows float64 `json:"Plan Rows"`
		} `json:"Plan"`
	}
	if err := json.Unmarshal(raw, &plan); err != nil {
		return 0, fmt.Errorf("estimate schedule keys: parse EXPLAIN plan: %w", err)
	}
	if len(plan) == 0 {
		return 0, fmt.Errorf("estimate schedule keys: empty EXPLAIN plan")
	}
	est := int64(plan[0].Plan.Rows)
	if est < 0 {
		est = 0
	}
	return est, nil
}

func (s *Store) AxisNormalized(ctx context.Context, source string) (*bool, error) {
	if source == PooledSource {
		return nil, nil
	}
	normalized, err := s.SourceNormalized(ctx, source)
	if err != nil {
		return nil, err
	}
	return &normalized, nil
}

func (s *Store) SourceExists(ctx context.Context, source string) (bool, error) {
	var exists bool
	if err := s.pool.QueryRow(ctx,
		`SELECT exists(SELECT 1 FROM bn.sources WHERE source=$1)`, source).Scan(&exists); err != nil {
		return false, fmt.Errorf("check source %q exists: %w", source, err)
	}
	return exists, nil
}

func maxWindowOrdinal(mode window.Mode, n int, count int64) int64 {
	if mode == window.None {
		return int64(n)
	}
	return count
}

func (s *Store) ScheduleKeyChunks(ctx context.Context, kt KeyTarget, curve v1.Curve, algo v1.Algo, source string, axisNormalized *bool) ([]DispatchJob, int, int, error) {
	if source == "" {
		return nil, 0, 0, fmt.Errorf("schedule key chunks: source is required")
	}
	if kt.SignatureCount <= 0 {
		return nil, 0, 0, fmt.Errorf("schedule key chunks: key_id=%d has signature_count %d (> 0 required)", kt.KeyID, kt.SignatureCount)
	}
	count := kt.SignatureCount

	var err error
	normalized := false
	if axisNormalized != nil {
		normalized = *axisNormalized
	} else {
		normalized, err = s.crossNormalized(ctx, s.pool, kt.Pubkey, source)
		if err != nil {
			return nil, 0, 0, err
		}
	}
	crosses, err := s.thresholdCrosses(ctx, s.pool, kt.Pubkey, curve, algo, source, normalized, 0, count)
	if err != nil {
		return nil, 0, 0, err
	}
	if len(crosses) == 0 {
		return nil, 0, 0, nil
	}
	var constituents []string
	if source == PooledSource {
		constituents, err = s.pooledConstituentSources(ctx, s.pool, kt.Pubkey)
		if err != nil {
			return nil, 0, 0, err
		}
	}

	snap := s.targetingSnapshot()
	planFor := func(biasType, position string) (WindowPlan, bool) {
		var (
			plan WindowPlan
			ok   bool
		)
		if source == PooledSource {
			plan, ok = pooledWindowPlan(constituents, snap, biasType, position)
		} else {
			plan, ok = snap.windowPlan(source, biasType, position)
		}
		if ok && s.scheduleWindowOverride != nil {
			plan.Mode = *s.scheduleWindowOverride
			plan.Stride = 0
		}
		return plan, ok
	}

	type cellPlan struct {
		param outbox.Param
		n     int
		plan  WindowPlan
	}
	plans := make([]cellPlan, 0, len(crosses))
	var maxOrdinal int64
	for _, c := range crosses {
		n := c.SignatureCount
		for _, p := range c.Params {
			biasType, position, err := paramTargetingClass(p.BiasType, p.BiasPosition)
			if err != nil {
				return nil, 0, 0, err
			}
			if s.scheduleClasses != nil && !s.scheduleClasses[targetingClassKey{biasType, position}] {
				continue
			}
			plan, ok := planFor(biasType, position)
			if !ok {
				return nil, 0, 0, fmt.Errorf(
					"schedule key chunks: key_id=%d cell N=%d class (%s,%s) survived the targeting gate but has no window plan — corrupt targeting state",
					kt.KeyID, n, biasType, position)
			}
			plans = append(plans, cellPlan{param: p, n: n, plan: plan})
			if o := maxWindowOrdinal(plan.Mode, n, count); o > maxOrdinal {
				maxOrdinal = o
			}
		}
	}

	seqs, err := orderedSignatureSeqs(ctx, s.pool, kt.KeyID, source, maxOrdinal)
	if err != nil {
		return nil, 0, 0, err
	}

	collected := make([]collectedCell, 0, len(plans))
	cellWindows := make([]jointCellWindows, 0, len(plans))
	for _, cp := range plans {
		windows, err := admitWindowsFromSeqs(seqs, count, cp.n, cp.plan, 0, kt.KeyID, source)
		if err != nil {
			return nil, 0, 0, fmt.Errorf("schedule key chunks: %w", err)
		}
		collected = append(collected, collectedCell{param: cp.param, n: cp.n, mode: cp.plan.Mode})
		cellWindows = append(cellWindows, jointCellWindows{N: cp.n, Windows: windows})
	}
	chunks, overlap := jointChunkWindows(cellWindows)
	jobs := buildSharedPoolJobs(kt.Pubkey, kt.KeyID, curve, algo, source, collected, chunks)
	return jobs, len(plans), overlap, nil
}

func (s *Store) ScheduleCursor(ctx context.Context, curve v1.Curve, algo v1.Algo, source string) (int64, error) {
	if source == "" {
		return 0, fmt.Errorf("schedule cursor: source is required")
	}
	var lastKeyID int64
	switch err := s.pool.QueryRow(ctx,
		`SELECT last_key_id FROM bn.schedule_cursor
		 WHERE curve=$1 AND algo=$2 AND source=$3`,
		int16(curve), int16(algo), source).Scan(&lastKeyID); {
	case err == nil:
		return lastKeyID, nil
	case errors.Is(err, pgx.ErrNoRows):
		return 0, nil
	default:
		return 0, fmt.Errorf("read schedule cursor (curve=%d algo=%d source=%q): %w", curve, algo, source, err)
	}
}
