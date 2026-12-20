package pgstore

import (
	"context"
	"fmt"
	"time"
)

type ClaimedAxis struct {
	KeyID   int64
	Source  string
	ClaimID string
}

var claimScheduleBatchSQL = fmt.Sprintf(`
UPDATE bn.pending_schedule SET claimed_at = now(), claim_id = gen_random_uuid()
WHERE (key_id, source) IN (
	SELECT key_id, source FROM bn.pending_schedule
	WHERE (key_id %% %d) = $1
	  AND (claimed_at IS NULL OR claimed_at < now() - make_interval(secs => $2))
	ORDER BY key_id, source
	FOR UPDATE SKIP LOCKED
	LIMIT $3
)
RETURNING key_id, source, claim_id::text`, PendingScheduleShardModulus)

func (s *Store) ClaimScheduleBatch(ctx context.Context, shard, k int, lease time.Duration) ([]ClaimedAxis, error) {
	if shard < 0 || shard >= PendingScheduleShardModulus {
		return nil, fmt.Errorf("claim schedule batch: shard %d out of range [0,%d)", shard, PendingScheduleShardModulus)
	}
	if k < 1 {
		return nil, fmt.Errorf("claim schedule batch: k must be >= 1, got %d", k)
	}
	if lease < 0 {
		return nil, fmt.Errorf("claim schedule batch: lease must be >= 0, got %s", lease)
	}
	rows, err := s.pool.Query(ctx, claimScheduleBatchSQL, shard, lease.Seconds(), k)
	if err != nil {
		return nil, fmt.Errorf("claim schedule batch (shard=%d k=%d): %w", shard, k, err)
	}
	defer rows.Close()
	var out []ClaimedAxis
	for rows.Next() {
		var a ClaimedAxis
		if err := rows.Scan(&a.KeyID, &a.Source, &a.ClaimID); err != nil {
			return nil, fmt.Errorf("scan claimed axis: %w", err)
		}
		out = append(out, a)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate claimed axes: %w", err)
	}
	return out, nil
}
