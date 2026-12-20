package pgstore

import (
	"context"
	"fmt"

	v1 "bn/schemas/gen/go/biased_nonces/v1"
)

type DispatchAxis struct {
	KeyID         int64
	Source        string
	ClaimID       string
	Pubkey        []byte
	Curve         v1.Curve
	Algo          v1.Algo
	Count         int64
	Status        int16
	LastScheduled int64
	DispatchedSeq int64
	Normalized    bool
}

const loadDispatchAxesSQL = `
SELECT i.key_id, i.source, p.pubkey, p.curve, p.algo,
       k.signature_count, k.status, k.last_scheduled_signature_count, k.dispatched_through_seq,
       CASE WHEN i.source = '@pooled' THEN
              (SELECT bool_or(src.normalized)
                 FROM bn.keys kk JOIN bn.sources src ON src.source = kk.source
                WHERE kk.pubkey = p.pubkey AND kk.source <> '@pooled')
            ELSE
              (SELECT src.normalized FROM bn.sources src WHERE src.source = i.source)
       END AS normalized
FROM unnest($1::bigint[], $2::text[]) AS i(key_id, source)
JOIN bn.pubkeys p ON p.key_id = i.key_id
JOIN bn.keys k ON k.pubkey = p.pubkey AND k.source = i.source`

func (s *Store) LoadDispatchAxes(ctx context.Context, claimed []ClaimedAxis) ([]DispatchAxis, []ClaimedAxis, error) {
	if len(claimed) == 0 {
		return nil, nil, nil
	}
	type axisKey struct {
		keyID  int64
		source string
	}
	keyIDs := make([]int64, len(claimed))
	sources := make([]string, len(claimed))
	claimByAxis := make(map[axisKey]string, len(claimed))
	for i, c := range claimed {
		keyIDs[i], sources[i] = c.KeyID, c.Source
		claimByAxis[axisKey{c.KeyID, c.Source}] = c.ClaimID
	}
	rows, err := s.pool.Query(ctx, loadDispatchAxesSQL, keyIDs, sources)
	if err != nil {
		return nil, nil, fmt.Errorf("load dispatch axes: %w", err)
	}
	defer rows.Close()
	out := make([]DispatchAxis, 0, len(claimed))
	for rows.Next() {
		var a DispatchAxis
		var curve, algo int16
		var normalized *bool
		if err := rows.Scan(&a.KeyID, &a.Source, &a.Pubkey, &curve, &algo,
			&a.Count, &a.Status, &a.LastScheduled, &a.DispatchedSeq, &normalized); err != nil {
			return nil, nil, fmt.Errorf("scan dispatch axis: %w", err)
		}
		a.Curve, a.Algo = v1.Curve(curve), v1.Algo(algo)
		if normalized == nil {
			return nil, nil, fmt.Errorf(
				"load dispatch axes: no registered orientation for (key_id=%d source=%q) — the source is not in bn.sources (or a @pooled key has no registered contributor)",
				a.KeyID, a.Source)
		}
		a.Normalized = *normalized
		claimID, ok := claimByAxis[axisKey{a.KeyID, a.Source}]
		if !ok {
			return nil, nil, fmt.Errorf("load dispatch axes: unexpected row (key_id=%d source=%q) not in the claimed set", a.KeyID, a.Source)
		}
		a.ClaimID = claimID
		if a.DispatchedSeq == 0 && a.LastScheduled > 0 && a.Count > 0 {
			return nil, nil, fmt.Errorf(
				"dispatch cursor not reconciled for (key_id=%d source=%q): last_scheduled=%d but dispatched_through_seq=0 — run `bn backfill-dispatch-cursor` before the dispatcher (dispatch cutover)",
				a.KeyID, a.Source, a.LastScheduled)
		}
		out = append(out, a)
	}
	if err := rows.Err(); err != nil {
		return nil, nil, fmt.Errorf("iterate dispatch axes: %w", err)
	}
	var orphans []ClaimedAxis
	if len(out) != len(claimed) {
		loaded := make(map[axisKey]struct{}, len(out))
		for _, a := range out {
			loaded[axisKey{a.KeyID, a.Source}] = struct{}{}
		}
		for _, c := range claimed {
			if _, ok := loaded[axisKey{c.KeyID, c.Source}]; !ok {
				orphans = append(orphans, c)
			}
		}
	}
	return out, orphans, nil
}

const releaseScheduleLeasesSQL = `
UPDATE bn.pending_schedule ps SET claimed_at = NULL, claim_id = NULL
FROM unnest($1::bigint[], $2::text[], $3::uuid[]) AS i(key_id, source, claim_id)
WHERE ps.key_id = i.key_id AND ps.source = i.source AND ps.claim_id = i.claim_id`

func (s *Store) ReleaseScheduleLeases(ctx context.Context, axes []ClaimedAxis) error {
	if len(axes) == 0 {
		return nil
	}
	keyIDs := make([]int64, len(axes))
	sources := make([]string, len(axes))
	claimIDs := make([]string, len(axes))
	for i, a := range axes {
		if a.KeyID <= 0 || a.Source == "" || a.ClaimID == "" {
			return fmt.Errorf("release schedule lease: key_id/source/claim_id required (got key_id=%d source=%q)", a.KeyID, a.Source)
		}
		keyIDs[i], sources[i], claimIDs[i] = a.KeyID, a.Source, a.ClaimID
	}
	if _, err := s.pool.Exec(ctx, releaseScheduleLeasesSQL, keyIDs, sources, claimIDs); err != nil {
		return fmt.Errorf("release schedule leases: %w", err)
	}
	return nil
}

const deleteOrphanAxesSQL = `
DELETE FROM bn.pending_schedule ps
USING unnest($1::bigint[], $2::text[], $3::uuid[]) AS i(key_id, source, claim_id)
WHERE ps.key_id = i.key_id AND ps.source = i.source AND ps.claim_id = i.claim_id
RETURNING ps.key_id, ps.source, ps.claim_id::text`

func (s *Store) DeleteOrphanAxes(ctx context.Context, orphans []ClaimedAxis) ([]ClaimedAxis, error) {
	if len(orphans) == 0 {
		return nil, nil
	}
	keyIDs := make([]int64, len(orphans))
	sources := make([]string, len(orphans))
	claimIDs := make([]string, len(orphans))
	for i, o := range orphans {
		if o.KeyID <= 0 || o.Source == "" || o.ClaimID == "" {
			return nil, fmt.Errorf("delete orphan axes: key_id/source/claim_id required (got key_id=%d source=%q)", o.KeyID, o.Source)
		}
		keyIDs[i], sources[i], claimIDs[i] = o.KeyID, o.Source, o.ClaimID
	}
	rows, err := s.pool.Query(ctx, deleteOrphanAxesSQL, keyIDs, sources, claimIDs)
	if err != nil {
		return nil, fmt.Errorf("delete orphan axes: %w", err)
	}
	defer rows.Close()
	var deleted []ClaimedAxis
	for rows.Next() {
		var a ClaimedAxis
		if err := rows.Scan(&a.KeyID, &a.Source, &a.ClaimID); err != nil {
			return nil, fmt.Errorf("scan deleted orphan axis: %w", err)
		}
		deleted = append(deleted, a)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate deleted orphan axes: %w", err)
	}
	return deleted, nil
}
