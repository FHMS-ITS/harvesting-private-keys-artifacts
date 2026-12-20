package pgstore

import (
	"context"
	"fmt"

	"github.com/jackc/pgx/v5"

	"bn/internal/window"
	v1 "bn/schemas/gen/go/biased_nonces/v1"
)

type CoverageRow struct {
	Curve        v1.Curve
	Algo         v1.Algo
	Source       string
	BiasType     string
	Position     string
	WindowMode   window.Mode
	WindowStride int
	LastKeyID    int64
}

type coveragePlan struct {
	biasType string
	position string
	mode     window.Mode
	stride   int
}

func enabledClassPlans(snap targetingSet, source string, classes map[targetingClassKey]bool) []coveragePlan {
	var plans []coveragePlan
	for k, p := range snap {
		if k.source != source {
			continue
		}
		if classes != nil && !classes[targetingClassKey{k.biasType, k.position}] {
			continue
		}
		plans = append(plans, coveragePlan{
			biasType: k.biasType,
			position: k.position,
			mode:     p.Mode,
			stride:   p.Stride,
		})
	}
	return plans
}

func (s *Store) AdvanceScheduleCursorAndCoverage(ctx context.Context, curve v1.Curve, algo v1.Algo, source string, keyID int64) error {
	if source == "" {
		return fmt.Errorf("advance schedule cursor+coverage: source is required")
	}
	if keyID <= 0 {
		return fmt.Errorf("advance schedule cursor+coverage: key_id must be > 0 (got %d)", keyID)
	}

	batch := &pgx.Batch{}
	batch.Queue(`
		INSERT INTO bn.schedule_cursor (curve, algo, source, last_key_id, updated_at)
		VALUES ($1,$2,$3,$4, now())
		ON CONFLICT (curve, algo, source)
		DO UPDATE SET last_key_id = GREATEST(bn.schedule_cursor.last_key_id, EXCLUDED.last_key_id),
		              updated_at = now()`,
		int16(curve), int16(algo), source, keyID)

	for _, p := range enabledClassPlans(s.targetingSnapshot(), source, s.scheduleClasses) {
		mode := p.mode
		var stride any
		if s.scheduleWindowOverride != nil {
			mode = *s.scheduleWindowOverride
		} else if p.mode == window.Step {
			stride = p.stride
		}
		batch.Queue(`
			INSERT INTO bn.schedule_coverage
				(curve, algo, source, bias_type, position, window_mode, window_stride, last_key_id, updated_at)
			VALUES ($1,$2,$3,$4,$5,$6,$7,$8, now())
			ON CONFLICT (curve, algo, source, bias_type, position, window_mode)
			DO UPDATE SET last_key_id = GREATEST(bn.schedule_coverage.last_key_id, EXCLUDED.last_key_id),
			              window_stride = EXCLUDED.window_stride,
			              updated_at = now()`,
			int16(curve), int16(algo), source, p.biasType, p.position, string(mode), stride, keyID)
	}

	br := s.pool.SendBatch(ctx, batch)
	defer br.Close()
	for i := 0; i < batch.Len(); i++ {
		if _, err := br.Exec(); err != nil {
			return fmt.Errorf("advance schedule cursor+coverage (curve=%d algo=%d source=%q): %w", curve, algo, source, err)
		}
	}
	return nil
}

func (s *Store) ScheduleCoverage(ctx context.Context) ([]CoverageRow, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT curve, algo, source, bias_type, position, window_mode,
		       COALESCE(window_stride, 0), last_key_id
		FROM bn.schedule_coverage
		ORDER BY curve, algo, source, bias_type, position, window_mode`)
	if err != nil {
		return nil, fmt.Errorf("read schedule_coverage: %w", err)
	}
	defer rows.Close()
	var out []CoverageRow
	for rows.Next() {
		var r CoverageRow
		var curve, algo int16
		var mode string
		if err := rows.Scan(&curve, &algo, &r.Source, &r.BiasType, &r.Position, &mode,
			&r.WindowStride, &r.LastKeyID); err != nil {
			return nil, fmt.Errorf("scan schedule_coverage row: %w", err)
		}
		r.Curve, r.Algo, r.WindowMode = v1.Curve(curve), v1.Algo(algo), window.Mode(mode)
		out = append(out, r)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate schedule_coverage rows: %w", err)
	}
	return out, nil
}
