package pgstore

import (
	"context"
	"fmt"
	"sort"
)

type CountHistogram struct {
	Source            string
	Curve             int16
	Algo              int16
	Normalized        bool
	Pubkeys           int64
	Signatures        int64
	MaxSignatureCount int
	Hist              map[int]int64
}

type CountHistogramQuery struct {
	Source     string
	Curve      int16
	Algo       int16
	ActiveOnly bool
}

type countHistRow struct {
	source         string
	curve          int16
	algo           int16
	normalized     bool
	signatureCount int64
	count          int64
}

func (s *Store) SignatureCountHistograms(ctx context.Context, q CountHistogramQuery) ([]CountHistogram, error) {
	sql := `
		SELECT k.source, k.curve, k.algo, sr.normalized, k.signature_count, count(*)
		FROM bn.keys k
		JOIN bn.sources sr ON sr.source = k.source
		WHERE k.source <> '@pooled' AND k.signature_count >= 1`
	var args []any
	if q.ActiveOnly {
		sql += ` AND k.status = 1`
	}
	if q.Source != "" {
		sql += ` AND k.source = $1 AND k.curve = $2 AND k.algo = $3`
		args = append(args, q.Source, q.Curve, q.Algo)
	}
	sql += ` GROUP BY k.source, k.curve, k.algo, sr.normalized, k.signature_count`

	rows, err := s.pool.Query(ctx, sql, args...)
	if err != nil {
		return nil, fmt.Errorf("query signature-count histograms: %w", err)
	}
	defer rows.Close()
	var scanned []countHistRow
	for rows.Next() {
		var r countHistRow
		if err := rows.Scan(&r.source, &r.curve, &r.algo, &r.normalized, &r.signatureCount, &r.count); err != nil {
			return nil, fmt.Errorf("scan histogram row: %w", err)
		}
		scanned = append(scanned, r)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate histogram rows: %w", err)
	}
	return foldCountHistograms(scanned), nil
}

func foldCountHistograms(rows []countHistRow) []CountHistogram {
	byTriple := make(map[[3]any]*CountHistogram)
	for _, r := range rows {
		key := [3]any{r.source, r.curve, r.algo}
		h := byTriple[key]
		if h == nil {
			h = &CountHistogram{
				Source:     r.source,
				Curve:      r.curve,
				Algo:       r.algo,
				Normalized: r.normalized,
				Hist:       make(map[int]int64),
			}
			byTriple[key] = h
		}
		n := int(r.signatureCount)
		h.Hist[n] += r.count
		h.Pubkeys += r.count
		h.Signatures += r.signatureCount * r.count
		if n > h.MaxSignatureCount {
			h.MaxSignatureCount = n
		}
	}
	out := make([]CountHistogram, 0, len(byTriple))
	for _, h := range byTriple {
		out = append(out, *h)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Source != out[j].Source {
			return out[i].Source < out[j].Source
		}
		if out[i].Curve != out[j].Curve {
			return out[i].Curve < out[j].Curve
		}
		return out[i].Algo < out[j].Algo
	})
	return out
}
