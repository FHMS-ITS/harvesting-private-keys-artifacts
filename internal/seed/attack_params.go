package seed

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"bn/internal/params"
)

type Result struct {
	Inserted  int
	Updated   int
	Unchanged int
}

type cell struct {
	Curve           string          `json:"curve"`
	Algo            string          `json:"algo"`
	BiasType        string          `json:"bias_type"`
	BiasPosition    string          `json:"bias_position"`
	BiasOffset      *int            `json:"bias_offset"`
	SignatureCount  int             `json:"signature_count"`
	BiasSize        int             `json:"bias_size"`
	Reduction       string          `json:"reduction"`
	ReductionParams json.RawMessage `json:"reduction_params"`
	EliminateAlpha  *bool           `json:"eliminate_alpha"`
	Normalized      *bool           `json:"normalized"`
}

var curveNbits = map[int16]int{
	1: 256,
	2: 256,
	3: 384,
	4: 521,
	5: 256,
	6: 384,
	7: 512,
	8: 253,
	9: 446,
}

type resolved struct {
	curve, algo, biasType, biasPosition int16
	normalized                          bool
	signatureCount, biasSize            int
	reduction                           string
	reductionParams                     string
	eliminateAlpha                      bool
}

func resolve(c cell, idx int) (resolved, error) {
	r := resolved{}
	var ok bool
	if r.curve, ok = params.CurveCode[c.Curve]; !ok {
		return r, fmt.Errorf("cell %d: unknown curve %q", idx, c.Curve)
	}
	if r.algo, ok = params.AlgoCode[c.Algo]; !ok {
		return r, fmt.Errorf("cell %d: unknown algo %q", idx, c.Algo)
	}
	if r.biasType, ok = params.BiasTypeCode[c.BiasType]; !ok {
		return r, fmt.Errorf("cell %d: unknown bias_type %q", idx, c.BiasType)
	}
	if c.Normalized == nil {
		return r, fmt.Errorf("cell %d: normalized is required", idx)
	}
	r.normalized = *c.Normalized
	if !params.Reductions[c.Reduction] {
		return r, fmt.Errorf("cell %d: unknown reduction %q (want flatter|lll|bkz)", idx, c.Reduction)
	}
	if c.SignatureCount <= 0 {
		return r, fmt.Errorf("cell %d: signature_count must be > 0, got %d", idx, c.SignatureCount)
	}
	nbits, known := curveNbits[r.curve]
	if !known {
		return r, fmt.Errorf("cell %d: no curve-order bit length known for curve %q", idx, c.Curve)
	}
	if c.SignatureCount > nbits {
		return r, fmt.Errorf(
			"cell %d: signature_count %d exceeds the %s order bit length %d (the tuner never emits a count above nbits; this row is hand-edited or corrupt)",
			idx, c.SignatureCount, c.Curve, nbits)
	}
	if c.BiasSize <= 0 {
		return r, fmt.Errorf("cell %d: bias_size must be > 0, got %d", idx, c.BiasSize)
	}
	if c.EliminateAlpha == nil {
		return r, fmt.Errorf("cell %d: eliminate_alpha is required", idx)
	}
	r.reduction = c.Reduction
	r.signatureCount = c.SignatureCount
	r.biasSize = c.BiasSize
	r.eliminateAlpha = *c.EliminateAlpha
	r.reductionParams = "{}"
	if len(c.ReductionParams) > 0 {
		r.reductionParams = string(c.ReductionParams)
	}

	if c.BiasPosition == "offset" {
		if c.BiasOffset == nil {
			return r, fmt.Errorf("cell %d: bias_offset is required for an offset bias", idx)
		}
		off := *c.BiasOffset
		if off <= 0 || off+c.BiasSize >= nbits {
			return r, fmt.Errorf(
				"cell %d: offset %d out of range for bias_size %d on %s (need 0 < offset and offset+bias_size < %d)",
				idx, off, c.BiasSize, c.Curve, nbits)
		}
		if r.eliminateAlpha {
			return r, fmt.Errorf("cell %d: offset bias with eliminate_alpha=true is not supported (offset rows are EHNP with α retained; the α-eliminated form was removed)", idx)
		}
		r.biasPosition = int16(params.PositionOffsetBase + off)
	} else {
		if c.BiasOffset != nil {
			return r, fmt.Errorf("cell %d: bias_offset is only valid for an offset bias, not %q", idx, c.BiasPosition)
		}
		var known bool
		if r.biasPosition, known = params.BiasPositionCode[c.BiasPosition]; !known {
			return r, fmt.Errorf("cell %d: unknown bias_position %q", idx, c.BiasPosition)
		}
	}

	if r.normalized && (r.biasType == params.BiasTypeCode["common"] || c.BiasPosition == "offset") {
		return r, fmt.Errorf(
			"cell %d: normalized=true is only valid for a zero prefix/suffix cell, not (bias_type=%q, bias_position=%q)",
			idx, c.BiasType, c.BiasPosition)
	}
	return r, nil
}

type flipKey struct {
	curve, algo, biasType, biasPosition int16
	signatureCount                      int
	normalized                          bool
}

func flipKeyOf(r resolved) flipKey {
	return flipKey{r.curve, r.algo, r.biasType, r.biasPosition, r.signatureCount, r.normalized}
}

func collapsePlateaus(rows []resolved) []resolved {
	pos := make(map[flipKey]int, len(rows))
	out := make([]resolved, 0, len(rows))
	for _, r := range rows {
		k := flipKeyOf(r)
		if i, ok := pos[k]; ok {
			if r.biasSize < out[i].biasSize {
				out[i] = r
			}
			continue
		}
		pos[k] = len(out)
		out = append(out, r)
	}
	return out
}

func LoadAttackParams(ctx context.Context, pool *pgxpool.Pool, data []byte, collapse bool) (Result, error) {
	dec := json.NewDecoder(bytes.NewReader(data))
	var rows []resolved
	for i := 0; ; i++ {
		var c cell
		if err := dec.Decode(&c); errors.Is(err, io.EOF) {
			break
		} else if err != nil {
			return Result{}, fmt.Errorf("parse attack-params JSONL (cell %d): %w", i, err)
		}
		r, err := resolve(c, i)
		if err != nil {
			return Result{}, err
		}
		rows = append(rows, r)
	}
	if collapse {
		rows = collapsePlateaus(rows)
	}

	tx, err := pool.Begin(ctx)
	if err != nil {
		return Result{}, fmt.Errorf("begin tx: %w", err)
	}
	defer tx.Rollback(ctx)

	var res Result
	for i, r := range rows {
		if err := upsertCell(ctx, tx, r, collapse, &res); err != nil {
			return Result{}, fmt.Errorf("cell %d: %w", i, err)
		}
	}

	if err := tx.Commit(ctx); err != nil {
		return Result{}, fmt.Errorf("commit tx: %w", err)
	}
	return res, nil
}

func upsertCell(ctx context.Context, tx pgx.Tx, r resolved, collapse bool, res *Result) error {
	var id string
	err := tx.QueryRow(ctx, `
		SELECT id FROM bn.attack_params
		WHERE active
		  AND curve=$1 AND algo=$2 AND bias_type=$3 AND bias_position=$4
		  AND signature_count=$5 AND bias_size=$6 AND reduction=$7
		  AND reduction_params=$8::jsonb AND eliminate_alpha=$9
		  AND normalized=$10`,
		r.curve, r.algo, r.biasType, r.biasPosition, r.signatureCount, r.biasSize,
		r.reduction, r.reductionParams, r.eliminateAlpha,
		r.normalized,
	).Scan(&id)
	if err == nil {
		res.Unchanged++
		return nil
	}
	if !errors.Is(err, pgx.ErrNoRows) {
		return fmt.Errorf("lookup identical active row: %w", err)
	}

	flipSQL := `
		UPDATE bn.attack_params SET active=false
		WHERE active
		  AND curve=$1 AND algo=$2 AND bias_type=$3 AND bias_position=$4
		  AND signature_count=$5 AND normalized=$6`
	args := []any{r.curve, r.algo, r.biasType, r.biasPosition, r.signatureCount, r.normalized}
	if !collapse {
		flipSQL += ` AND bias_size=$7`
		args = append(args, r.biasSize)
	}
	tag, err := tx.Exec(ctx, flipSQL, args...)
	if err != nil {
		return fmt.Errorf("flip prior active row: %w", err)
	}

	if _, err := tx.Exec(ctx, `
		INSERT INTO bn.attack_params
		    (curve, algo, bias_type, bias_position, bias_size, signature_count,
		     reduction, reduction_params, eliminate_alpha,
		     normalized, active)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,true)`,
		r.curve, r.algo, r.biasType, r.biasPosition, r.biasSize, r.signatureCount,
		r.reduction, r.reductionParams, r.eliminateAlpha,
		r.normalized); err != nil {
		return fmt.Errorf("insert active row: %w", err)
	}

	if tag.RowsAffected() > 0 {
		res.Updated++
	} else {
		res.Inserted++
	}
	return nil
}
