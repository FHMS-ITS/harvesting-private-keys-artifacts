package pgstore

import (
	"context"
	"fmt"
	"sort"
)

type SourceStat struct {
	Source     string
	Signatures int64
	Keys       int64
}

type sourceStatDelta struct{ sigs, keys int64 }

func (s *Store) addSourceStat(source string, sigs, keys int64) {
	s.sourceStatsMu.Lock()
	defer s.sourceStatsMu.Unlock()
	d := s.sourceStatsPending[source]
	d.sigs += sigs
	d.keys += keys
	s.sourceStatsPending[source] = d
}

func (s *Store) FlushSourceStats(ctx context.Context) error {
	s.sourceStatsMu.Lock()
	if len(s.sourceStatsPending) == 0 {
		s.sourceStatsMu.Unlock()
		return nil
	}
	pending := s.sourceStatsPending
	s.sourceStatsPending = make(map[string]sourceStatDelta, len(pending))
	s.sourceStatsMu.Unlock()

	if err := s.upsertSourceStats(ctx, pending); err != nil {
		s.mergeSourceStatsBack(pending)
		return err
	}
	return nil
}

func (s *Store) upsertSourceStats(ctx context.Context, pending map[string]sourceStatDelta) error {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return fmt.Errorf("begin source_stats flush: %w", err)
	}
	defer tx.Rollback(ctx)
	for source, d := range pending {
		if _, err := tx.Exec(ctx, `
			INSERT INTO bn.source_stats (source, signatures, keys) VALUES ($1, $2, $3)
			ON CONFLICT (source) DO UPDATE SET
			  signatures = bn.source_stats.signatures + EXCLUDED.signatures,
			  keys       = bn.source_stats.keys       + EXCLUDED.keys,
			  updated_at = now()`,
			source, d.sigs, d.keys); err != nil {
			return fmt.Errorf("flush source_stats %q: %w", source, err)
		}
	}
	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("commit source_stats flush: %w", err)
	}
	return nil
}

func (s *Store) mergeSourceStatsBack(pending map[string]sourceStatDelta) {
	s.sourceStatsMu.Lock()
	defer s.sourceStatsMu.Unlock()
	for source, d := range pending {
		cur := s.sourceStatsPending[source]
		cur.sigs += d.sigs
		cur.keys += d.keys
		s.sourceStatsPending[source] = cur
	}
}

func (s *Store) ReconcileSourceStats(ctx context.Context) ([]SourceStat, error) {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return nil, fmt.Errorf("begin reconcile tx: %w", err)
	}
	defer tx.Rollback(ctx)

	if _, err := tx.Exec(ctx, `DELETE FROM bn.source_stats`); err != nil {
		return nil, fmt.Errorf("clear source_stats: %w", err)
	}
	rows, err := tx.Query(ctx, `
		INSERT INTO bn.source_stats (source, signatures, keys)
		SELECT source, COALESCE(sum(signature_count), 0), count(*)
		FROM bn.keys
		WHERE source <> '@pooled'
		GROUP BY source
		RETURNING source, signatures, keys`)
	if err != nil {
		return nil, fmt.Errorf("rebuild source_stats: %w", err)
	}
	var out []SourceStat
	for rows.Next() {
		var st SourceStat
		if err := rows.Scan(&st.Source, &st.Signatures, &st.Keys); err != nil {
			rows.Close()
			return nil, fmt.Errorf("scan source_stats row: %w", err)
		}
		out = append(out, st)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate source_stats rows: %w", err)
	}
	if err := tx.Commit(ctx); err != nil {
		return nil, fmt.Errorf("commit reconcile tx: %w", err)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Source < out[j].Source })
	return out, nil
}
