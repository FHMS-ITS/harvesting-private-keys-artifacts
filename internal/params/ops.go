package params

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

const cellKeyCols = "curve, algo, normalized, bias_type, bias_position, bias_size, signature_count"

type querier interface {
	Query(context.Context, string, ...any) (pgx.Rows, error)
}

func (f Filter) where() (string, []any) {
	var conds []string
	var args []any
	ph := func(v any) string {
		args = append(args, v)
		return fmt.Sprintf("$%d", len(args))
	}
	if f.Curve != nil {
		conds = append(conds, "curve = "+ph(*f.Curve))
	}
	if f.Algo != nil {
		conds = append(conds, "algo = "+ph(*f.Algo))
	}
	if f.BiasType != nil {
		conds = append(conds, "bias_type = "+ph(*f.BiasType))
	}
	if f.Position != nil {
		conds = append(conds, rangeClause("bias_position", *f.Position, ph))
	}
	if f.BiasSize != nil {
		conds = append(conds, rangeClause("bias_size", *f.BiasSize, ph))
	}
	if f.Count != nil {
		conds = append(conds, rangeClause("signature_count", *f.Count, ph))
	}
	if f.Reduction != nil {
		conds = append(conds, "reduction = "+ph(*f.Reduction))
	}
	if f.Normalized != nil {
		conds = append(conds, "normalized = "+ph(*f.Normalized))
	}
	if f.EliminateAlpha != nil {
		conds = append(conds, "eliminate_alpha = "+ph(*f.EliminateAlpha))
	}
	if f.Active != nil {
		conds = append(conds, "active = "+ph(*f.Active))
	}
	if f.ID != nil {
		conds = append(conds, "id = "+ph(*f.ID))
	}
	if len(conds) == 0 {
		return "TRUE", nil
	}
	return strings.Join(conds, " AND "), args
}

func rangeClause(col string, r Range, ph func(any) string) string {
	if r.Min != nil && r.Max != nil && *r.Min == *r.Max {
		return col + " = " + ph(*r.Min)
	}
	var parts []string
	if r.Min != nil {
		parts = append(parts, col+" >= "+ph(*r.Min))
	}
	if r.Max != nil {
		parts = append(parts, col+" <= "+ph(*r.Max))
	}
	return strings.Join(parts, " AND ")
}

type Row struct {
	ID             uuid.UUID
	Curve          string
	Algo           string
	BiasType       string
	BiasPosition   string
	BiasSize       int
	SignatureCount int
	Reduction      string
	Normalized     bool
	EliminateAlpha bool
	Active         bool
	CreatedAt      time.Time
}

func List(ctx context.Context, pool *pgxpool.Pool, f Filter) ([]Row, error) {
	where, args := f.where()
	rows, err := pool.Query(ctx, `
		SELECT id, curve, algo, bias_type, bias_position, bias_size,
		       signature_count, reduction, normalized, eliminate_alpha, active, created_at
		FROM bn.attack_params
		WHERE `+where+`
		ORDER BY `+cellKeyCols+`, created_at DESC`, args...)
	if err != nil {
		return nil, fmt.Errorf("list params: %w", err)
	}
	defer rows.Close()
	var out []Row
	for rows.Next() {
		var (
			r                          Row
			curve, algo, biasType, pos int16
		)
		if err := rows.Scan(&r.ID, &curve, &algo, &biasType, &pos, &r.BiasSize,
			&r.SignatureCount, &r.Reduction, &r.Normalized, &r.EliminateAlpha,
			&r.Active, &r.CreatedAt); err != nil {
			return nil, fmt.Errorf("scan param row: %w", err)
		}
		r.Curve = decodeName(curveName, curve, "curve")
		r.Algo = decodeName(algoName, algo, "algo")
		r.BiasType = decodeName(biasTypeName, biasType, "bias_type")
		r.BiasPosition = DecodeBiasPosition(pos)
		out = append(out, r)
	}
	return out, rows.Err()
}

func decodeName(m map[int16]string, code int16, col string) string {
	if name, ok := m[code]; ok {
		return name
	}
	return fmt.Sprintf("%s=%d", col, code)
}

func Deactivate(ctx context.Context, pool *pgxpool.Pool, f Filter, dryRun bool) (int, error) {
	where, args := f.where()
	pred := "active = true AND (" + where + ")"
	if dryRun {
		var n int
		if err := pool.QueryRow(ctx,
			"SELECT count(*) FROM bn.attack_params WHERE "+pred, args...).Scan(&n); err != nil {
			return 0, fmt.Errorf("count deactivate targets: %w", err)
		}
		return n, nil
	}
	tag, err := pool.Exec(ctx,
		"UPDATE bn.attack_params SET active = false WHERE "+pred, args...)
	if err != nil {
		return 0, fmt.Errorf("deactivate params: %w", err)
	}
	return int(tag.RowsAffected()), nil
}

type ActivateResult struct {
	Activated  int
	Superseded int
}

type collision struct {
	id                                  uuid.UUID
	curve, algo, biasType, biasPosition int16
	biasSize, signatureCount            int
	normalized                          bool
}

func Activate(ctx context.Context, pool *pgxpool.Pool, f Filter, supersede, dryRun bool) (ActivateResult, error) {
	tx, err := pool.Begin(ctx)
	if err != nil {
		return ActivateResult{}, fmt.Errorf("begin: %w", err)
	}
	defer tx.Rollback(ctx)

	where, args := f.where()

	targetIDs, err := scanIDs(ctx, tx, `
		SELECT DISTINCT ON (`+cellKeyCols+`) id
		FROM bn.attack_params
		WHERE `+where+`
		ORDER BY `+cellKeyCols+`, created_at DESC`, args)
	if err != nil {
		return ActivateResult{}, fmt.Errorf("select activate targets: %w", err)
	}
	if len(targetIDs) == 0 {
		return ActivateResult{}, nil
	}

	collisions, err := scanCollisions(ctx, tx, targetIDs)
	if err != nil {
		return ActivateResult{}, fmt.Errorf("detect activate collisions: %w", err)
	}
	if len(collisions) > 0 && !supersede {
		return ActivateResult{}, fmt.Errorf(
			"activate refused: %d cell key(s) already have an active row (pass --supersede to replace them): %s",
			len(collisions), describeCollisions(collisions))
	}

	var activatable int
	if err := tx.QueryRow(ctx,
		"SELECT count(*) FROM bn.attack_params WHERE id = ANY($1) AND active = false",
		targetIDs).Scan(&activatable); err != nil {
		return ActivateResult{}, fmt.Errorf("count activatable targets: %w", err)
	}

	if dryRun {
		return ActivateResult{Activated: activatable, Superseded: len(collisions)}, nil
	}

	if len(collisions) > 0 {
		collIDs := make([]uuid.UUID, len(collisions))
		for i, c := range collisions {
			collIDs[i] = c.id
		}
		if _, err := tx.Exec(ctx,
			"UPDATE bn.attack_params SET active = false WHERE id = ANY($1)", collIDs); err != nil {
			return ActivateResult{}, fmt.Errorf("supersede colliding rows: %w", err)
		}
	}
	tag, err := tx.Exec(ctx,
		"UPDATE bn.attack_params SET active = true WHERE id = ANY($1) AND active = false", targetIDs)
	if err != nil {
		return ActivateResult{}, fmt.Errorf("activate params: %w", err)
	}
	if err := tx.Commit(ctx); err != nil {
		return ActivateResult{}, fmt.Errorf("commit activate: %w", err)
	}
	return ActivateResult{Activated: int(tag.RowsAffected()), Superseded: len(collisions)}, nil
}

func scanIDs(ctx context.Context, q querier, sql string, args []any) ([]uuid.UUID, error) {
	rows, err := q.Query(ctx, sql, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var ids []uuid.UUID
	for rows.Next() {
		var id uuid.UUID
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		ids = append(ids, id)
	}
	return ids, rows.Err()
}

func scanCollisions(ctx context.Context, q querier, targetIDs []uuid.UUID) ([]collision, error) {
	rows, err := q.Query(ctx, `
		SELECT ap.id, ap.curve, ap.algo, ap.bias_type, ap.bias_position,
		       ap.bias_size, ap.signature_count, ap.normalized
		FROM bn.attack_params ap
		JOIN bn.attack_params t USING (`+cellKeyCols+`)
		WHERE t.id = ANY($1) AND ap.active = true AND ap.id <> t.id`, targetIDs)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []collision
	for rows.Next() {
		var c collision
		if err := rows.Scan(&c.id, &c.curve, &c.algo, &c.biasType, &c.biasPosition,
			&c.biasSize, &c.signatureCount, &c.normalized); err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

func describeCollisions(cs []collision) string {
	const max = 5
	parts := make([]string, 0, len(cs))
	for i, c := range cs {
		if i == max {
			parts = append(parts, fmt.Sprintf("… and %d more", len(cs)-max))
			break
		}
		parts = append(parts, fmt.Sprintf("%s/%s %s-%s bias=%d count=%d normalized=%t",
			curveName[c.curve], algoName[c.algo], biasTypeName[c.biasType],
			DecodeBiasPosition(c.biasPosition), c.biasSize, c.signatureCount, c.normalized))
	}
	return strings.Join(parts, "; ")
}
