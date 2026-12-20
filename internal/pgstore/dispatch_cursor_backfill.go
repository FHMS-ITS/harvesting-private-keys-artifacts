package pgstore

import (
	"context"
	"fmt"
)

const backfillDispatchCursorPerSourceSQL = `
WITH ranked AS (
	SELECT key_id, source, ingest_seq,
	       row_number() OVER (PARTITION BY key_id, source ORDER BY ingest_seq) AS rn
	FROM bn.signatures
	WHERE key_id >= $1 AND key_id < $2
)
UPDATE bn.keys k
SET dispatched_through_seq = r.ingest_seq, updated_at = now()
FROM bn.pubkeys p, ranked r
WHERE k.pubkey = p.pubkey
  AND r.key_id = p.key_id
  AND r.source = k.source
  AND p.key_id >= $1 AND p.key_id < $2
  AND k.source <> '@pooled'
  AND k.last_scheduled_signature_count > 0
  AND k.dispatched_through_seq = 0
  AND r.rn = k.last_scheduled_signature_count`

const backfillDispatchCursorPooledSQL = `
WITH ranked AS (
	SELECT key_id, ingest_seq,
	       row_number() OVER (PARTITION BY key_id ORDER BY ingest_seq) AS rn
	FROM bn.signatures
	WHERE key_id >= $1 AND key_id < $2
)
UPDATE bn.keys k
SET dispatched_through_seq = r.ingest_seq, updated_at = now()
FROM bn.pubkeys p, ranked r
WHERE k.pubkey = p.pubkey
  AND r.key_id = p.key_id
  AND p.key_id >= $1 AND p.key_id < $2
  AND k.source = '@pooled'
  AND k.last_scheduled_signature_count > 0
  AND k.dispatched_through_seq = 0
  AND r.rn = k.last_scheduled_signature_count`

func (s *Store) BackfillDispatchCursor(ctx context.Context, keyIDLo, keyIDHi int64) (int64, error) {
	if keyIDLo < 0 || keyIDHi < keyIDLo {
		return 0, fmt.Errorf("backfill dispatch cursor: invalid key_id range [%d,%d)", keyIDLo, keyIDHi)
	}
	var total int64
	for _, sql := range []string{backfillDispatchCursorPerSourceSQL, backfillDispatchCursorPooledSQL} {
		tag, err := s.pool.Exec(ctx, sql, keyIDLo, keyIDHi)
		if err != nil {
			return total, fmt.Errorf("backfill dispatch cursor [%d,%d): %w", keyIDLo, keyIDHi, err)
		}
		total += tag.RowsAffected()
	}
	return total, nil
}
