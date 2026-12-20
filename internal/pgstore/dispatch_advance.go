package pgstore

import (
	"context"
	"fmt"

	"github.com/jackc/pgx/v5"
)

type DispatchAdvance struct {
	KeyID      int64
	Source     string
	ClaimID    string
	EndOrdinal int64
	EndSeq     int64
}

const advanceDispatchCursorSQL = `
UPDATE bn.keys SET
	last_scheduled_signature_count = GREATEST(last_scheduled_signature_count, $3),
	dispatched_through_seq = GREATEST(dispatched_through_seq, $4),
	updated_at = now()
WHERE source = $2
  AND pubkey = (SELECT pubkey FROM bn.pubkeys WHERE key_id = $1)`

func (s *Store) AdvanceDispatchCursors(ctx context.Context, advances []DispatchAdvance) error {
	if len(advances) == 0 {
		return nil
	}
	batch := &pgx.Batch{}
	for _, a := range advances {
		if a.KeyID <= 0 || a.Source == "" || a.ClaimID == "" {
			return fmt.Errorf("advance dispatch cursor: axis key_id/source/claim_id required (got key_id=%d source=%q)", a.KeyID, a.Source)
		}
		batch.Queue(advanceDispatchCursorSQL, a.KeyID, a.Source, a.EndOrdinal, a.EndSeq)
	}
	br := s.pool.SendBatch(ctx, batch)
	var scanErr error
	for i := range advances {
		tag, err := br.Exec()
		switch {
		case err != nil:
			if scanErr == nil {
				scanErr = fmt.Errorf("advance dispatch cursor (key_id=%d source=%q): %w", advances[i].KeyID, advances[i].Source, err)
			}
		case tag.RowsAffected() != 1:
			if scanErr == nil {
				scanErr = fmt.Errorf("advance dispatch cursor (key_id=%d source=%q): bn.keys row absent (RowsAffected=%d) — integrity violation post-load",
					advances[i].KeyID, advances[i].Source, tag.RowsAffected())
			}
		}
	}
	if closeErr := br.Close(); scanErr == nil && closeErr != nil {
		return fmt.Errorf("close advance batch: %w", closeErr)
	}
	return scanErr
}
