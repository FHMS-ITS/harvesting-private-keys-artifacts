package pgstore

import (
	"context"
	"fmt"
	"sort"

	"github.com/jackc/pgx/v5"
)

type DispatchFinal struct {
	KeyID      int64
	Source     string
	ClaimID    string
	EndOrdinal int64
	EndSeq     int64
}

const lockAxesForFinalizeSQL = `
SELECT i.key_id
FROM unnest($1::bigint[], $2::text[]) AS i(key_id, source)
JOIN bn.pubkeys p ON p.key_id = i.key_id
JOIN bn.keys k ON k.pubkey = p.pubkey AND k.source = i.source
FOR UPDATE OF k`

const finalizeDispatchAxesSQL = `
WITH input(key_id, source, claim_id, end_ord, end_seq) AS (
	SELECT * FROM unnest($1::bigint[], $2::text[], $3::uuid[], $4::bigint[], $5::bigint[])
),
locked AS MATERIALIZED (
	SELECT i.key_id, i.source, i.claim_id, i.end_ord, i.end_seq,
	       k.pubkey, k.signature_count AS fresh_count
	FROM input i
	JOIN bn.pubkeys p ON p.key_id = i.key_id
	JOIN bn.keys k ON k.pubkey = p.pubkey AND k.source = i.source
),
adv AS (
	UPDATE bn.keys k SET
		last_scheduled_signature_count = LEAST(GREATEST(k.last_scheduled_signature_count, l.end_ord), l.fresh_count),
		dispatched_through_seq = GREATEST(k.dispatched_through_seq, l.end_seq),
		updated_at = now()
	FROM locked l
	WHERE k.pubkey = l.pubkey AND k.source = l.source
	RETURNING l.key_id
),
del AS (
	DELETE FROM bn.pending_schedule ps
	USING locked l
	WHERE ps.key_id = l.key_id AND ps.source = l.source AND ps.claim_id = l.claim_id
	  AND l.fresh_count <= l.end_ord
	RETURNING ps.key_id
),
rel AS (
	UPDATE bn.pending_schedule ps SET claimed_at = NULL, claim_id = NULL
	FROM locked l
	WHERE ps.key_id = l.key_id AND ps.source = l.source AND ps.claim_id = l.claim_id
	  AND l.fresh_count > l.end_ord
	RETURNING ps.key_id
)
SELECT (SELECT count(*) FROM del), (SELECT count(*) FROM rel)`

func (s *Store) FinalizeDispatchAxes(ctx context.Context, finals []DispatchFinal) (deleted, released int64, err error) {
	if len(finals) == 0 {
		return 0, 0, nil
	}
	finals = append([]DispatchFinal(nil), finals...)
	sort.Slice(finals, func(i, j int) bool {
		if finals[i].KeyID != finals[j].KeyID {
			return finals[i].KeyID < finals[j].KeyID
		}
		return finals[i].Source < finals[j].Source
	})
	keyIDs := make([]int64, len(finals))
	sources := make([]string, len(finals))
	claimIDs := make([]string, len(finals))
	endOrds := make([]int64, len(finals))
	endSeqs := make([]int64, len(finals))
	for i, f := range finals {
		if f.KeyID <= 0 || f.Source == "" || f.ClaimID == "" {
			return 0, 0, fmt.Errorf("finalize dispatch axis: key_id/source/claim_id required (got key_id=%d source=%q)", f.KeyID, f.Source)
		}
		keyIDs[i], sources[i], claimIDs[i], endOrds[i], endSeqs[i] = f.KeyID, f.Source, f.ClaimID, f.EndOrdinal, f.EndSeq
	}
	tx, err := s.pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
	if err != nil {
		return 0, 0, fmt.Errorf("finalize dispatch axes: begin: %w", err)
	}
	defer tx.Rollback(ctx)
	b := &pgx.Batch{}
	b.Queue(lockAxesForFinalizeSQL, keyIDs, sources)
	b.Queue(finalizeDispatchAxesSQL, keyIDs, sources, claimIDs, endOrds, endSeqs)
	br := tx.SendBatch(ctx, b)
	if _, err := br.Exec(); err != nil {
		br.Close()
		return 0, 0, fmt.Errorf("finalize dispatch axes: lock: %w", err)
	}
	if err := br.QueryRow().Scan(&deleted, &released); err != nil {
		br.Close()
		return 0, 0, fmt.Errorf("finalize dispatch axes: %w", err)
	}
	if err := br.Close(); err != nil {
		return 0, 0, fmt.Errorf("finalize dispatch axes: close batch: %w", err)
	}
	if err := tx.Commit(ctx); err != nil {
		return 0, 0, fmt.Errorf("finalize dispatch axes: commit: %w", err)
	}
	return deleted, released, nil
}

const finalizeNoWorkAxesSQL = `
WITH input(key_id, source, claim_id) AS (
	SELECT * FROM unnest($1::bigint[], $2::text[], $3::uuid[])
),
locked AS MATERIALIZED (
	SELECT i.key_id, i.source, i.claim_id, k.pubkey, k.signature_count AS fresh_count,
	       CASE WHEN i.source = '@pooled'
	            THEN (SELECT COALESCE(max(ingest_seq), 0) FROM bn.signatures WHERE key_id = i.key_id)
	            ELSE (SELECT COALESCE(max(ingest_seq), 0) FROM bn.signatures WHERE key_id = i.key_id AND source = i.source)
	       END AS tip
	FROM input i
	JOIN bn.pubkeys p ON p.key_id = i.key_id
	JOIN bn.keys k ON k.pubkey = p.pubkey AND k.source = i.source
),
adv AS (
	UPDATE bn.keys k SET
		last_scheduled_signature_count = GREATEST(k.last_scheduled_signature_count, l.fresh_count),
		dispatched_through_seq = GREATEST(k.dispatched_through_seq, l.tip),
		updated_at = now()
	FROM locked l
	WHERE k.pubkey = l.pubkey AND k.source = l.source
	RETURNING l.key_id
),
del AS (
	DELETE FROM bn.pending_schedule ps
	USING locked l
	WHERE ps.key_id = l.key_id AND ps.source = l.source AND ps.claim_id = l.claim_id
	RETURNING ps.key_id
)
SELECT (SELECT count(*) FROM del)`

func (s *Store) FinalizeNoWorkAxes(ctx context.Context, axes []ClaimedAxis) (int64, error) {
	if len(axes) == 0 {
		return 0, nil
	}
	axes = append([]ClaimedAxis(nil), axes...)
	sort.Slice(axes, func(i, j int) bool {
		if axes[i].KeyID != axes[j].KeyID {
			return axes[i].KeyID < axes[j].KeyID
		}
		return axes[i].Source < axes[j].Source
	})
	keyIDs := make([]int64, len(axes))
	sources := make([]string, len(axes))
	claimIDs := make([]string, len(axes))
	for i, a := range axes {
		if a.KeyID <= 0 || a.Source == "" || a.ClaimID == "" {
			return 0, fmt.Errorf("finalize no-work axis: key_id/source/claim_id required (got key_id=%d source=%q)", a.KeyID, a.Source)
		}
		keyIDs[i], sources[i], claimIDs[i] = a.KeyID, a.Source, a.ClaimID
	}
	tx, err := s.pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
	if err != nil {
		return 0, fmt.Errorf("finalize no-work axes: begin: %w", err)
	}
	defer tx.Rollback(ctx)
	b := &pgx.Batch{}
	b.Queue(lockAxesForFinalizeSQL, keyIDs, sources)
	b.Queue(finalizeNoWorkAxesSQL, keyIDs, sources, claimIDs)
	br := tx.SendBatch(ctx, b)
	var deleted int64
	if _, err := br.Exec(); err != nil {
		br.Close()
		return 0, fmt.Errorf("finalize no-work axes: lock: %w", err)
	}
	if err := br.QueryRow().Scan(&deleted); err != nil {
		br.Close()
		return 0, fmt.Errorf("finalize no-work axes: %w", err)
	}
	if err := br.Close(); err != nil {
		return 0, fmt.Errorf("finalize no-work axes: close batch: %w", err)
	}
	if err := tx.Commit(ctx); err != nil {
		return 0, fmt.Errorf("finalize no-work axes: commit: %w", err)
	}
	return deleted, nil
}
