package pgstore

import (
	"context"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"

	"bn/internal/window"
)

func validTargetingBiasType(biasType string) bool {
	return biasType == targetBiasTypeZero || biasType == targetBiasTypeCommon
}

func validTargetingPosition(position string) bool {
	return position == targetPositionPrefix || position == targetPositionSuffix ||
		position == targetPositionOffset
}

type TargetingRow struct {
	Source       string
	BiasType     string
	Position     string
	Enabled      bool
	UpdatedAt    time.Time
	Note         string
	WindowMode   string
	WindowStride int
}

type WindowPlan struct {
	Mode   window.Mode
	Stride int
}

func (p WindowPlan) Validate() error {
	return window.ValidateTraversal(p.Mode, p.Stride)
}

func (s *Store) SetTargeting(ctx context.Context, source, biasType, position string, enabled bool, note string) error {
	return s.SetTargetingBatch(ctx, []string{source}, []string{biasType}, []string{position}, enabled, note, WindowPlan{Mode: window.Slide})
}

func (s *Store) SetTargetingBatch(ctx context.Context, sources, biasTypes, positions []string, enabled bool, note string, plan WindowPlan) error {
	if len(sources) == 0 || len(biasTypes) == 0 || len(positions) == 0 {
		return fmt.Errorf("targeting: sources, types, and positions must each be non-empty")
	}
	for _, biasType := range biasTypes {
		if !validTargetingBiasType(biasType) {
			return fmt.Errorf("targeting: unknown bias_type %q (expected zero|common)", biasType)
		}
	}
	for _, position := range positions {
		if !validTargetingPosition(position) {
			return fmt.Errorf("targeting: unknown position %q (expected prefix|suffix|offset)", position)
		}
	}
	if enabled {
		if err := plan.Validate(); err != nil {
			return err
		}
	}
	action := "disable"
	if enabled {
		action = "enable"
	}
	var modeArg, strideArg any
	if enabled {
		modeArg = string(plan.Mode)
		if plan.Mode == window.Step {
			strideArg = plan.Stride
		}
	}

	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return fmt.Errorf("begin set targeting batch: %w", err)
	}
	defer tx.Rollback(ctx)

	for _, source := range sources {
		var exists bool
		if err := tx.QueryRow(ctx,
			`SELECT exists(SELECT 1 FROM bn.sources WHERE source=$1)`, source).Scan(&exists); err != nil {
			return fmt.Errorf("check source %q: %w", source, err)
		}
		if !exists {
			return fmt.Errorf("targeting: source %q is not registered in bn.sources", source)
		}
		for _, biasType := range biasTypes {
			for _, position := range positions {
				if _, err := tx.Exec(ctx, `
					INSERT INTO bn.attack_targeting (source, bias_type, position, enabled, note, window_mode, window_stride)
					VALUES ($1,$2,$3,$4,$5,$6,$7)
					ON CONFLICT (source, bias_type, position)
					DO UPDATE SET enabled=EXCLUDED.enabled, note=EXCLUDED.note, updated_at=now(),
					              window_mode=EXCLUDED.window_mode, window_stride=EXCLUDED.window_stride`,
					source, biasType, position, enabled, note, modeArg, strideArg); err != nil {
					return fmt.Errorf("upsert attack_targeting: %w", err)
				}
				if _, err := tx.Exec(ctx, `
					INSERT INTO bn.attack_targeting_log (source, bias_type, position, action, note, window_mode, window_stride)
					VALUES ($1,$2,$3,$4,$5,$6,$7)`,
					source, biasType, position, action, note, modeArg, strideArg); err != nil {
					return fmt.Errorf("append attack_targeting_log: %w", err)
				}
			}
		}
	}
	if _, err := tx.Exec(ctx, `NOTIFY attack_targeting`); err != nil {
		return fmt.Errorf("notify attack_targeting: %w", err)
	}
	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("commit set targeting batch: %w", err)
	}
	return nil
}

func (s *Store) ListTargeting(ctx context.Context, source string) ([]TargetingRow, error) {
	var rows pgx.Rows
	var err error
	if source == "" {
		rows, err = s.pool.Query(ctx, `
			SELECT source, bias_type, position, enabled, updated_at, COALESCE(note,''),
			       COALESCE(window_mode, ''), COALESCE(window_stride, 0)
			FROM bn.attack_targeting ORDER BY source, bias_type, position`)
	} else {
		rows, err = s.pool.Query(ctx, `
			SELECT source, bias_type, position, enabled, updated_at, COALESCE(note,''),
			       COALESCE(window_mode, ''), COALESCE(window_stride, 0)
			FROM bn.attack_targeting WHERE source=$1 ORDER BY source, bias_type, position`, source)
	}
	if err != nil {
		return nil, fmt.Errorf("list attack_targeting: %w", err)
	}
	defer rows.Close()
	var out []TargetingRow
	for rows.Next() {
		var r TargetingRow
		if err := rows.Scan(&r.Source, &r.BiasType, &r.Position, &r.Enabled, &r.UpdatedAt, &r.Note,
			&r.WindowMode, &r.WindowStride); err != nil {
			return nil, fmt.Errorf("scan attack_targeting row: %w", err)
		}
		out = append(out, r)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate attack_targeting rows: %w", err)
	}
	return out, nil
}
