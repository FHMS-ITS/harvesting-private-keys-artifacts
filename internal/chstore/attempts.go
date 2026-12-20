package chstore

import (
	"context"
	"fmt"

	"github.com/ClickHouse/clickhouse-go/v2"

	"bn/internal/attemptrow"
)

var insertSettings = clickhouse.Settings{
	"async_insert":          1,
	"wait_for_async_insert": 1,
}

func (s *Store) InsertAttempts(ctx context.Context, rows []attemptrow.Row) error {
	if len(rows) == 0 {
		return nil
	}
	ctx = clickhouse.Context(ctx, clickhouse.WithSettings(insertSettings))
	batch, err := s.conn.PrepareBatch(ctx,
		"INSERT INTO bn.attempts_ledger "+
			"(pubkey, source, bias_type, bias_position, bias_size, signature_count, "+
			"normalized, wall_time_us, reductions, completed_at_ms, outcome, curve, "+
			"algo, job_id, error_message)")
	if err != nil {
		return fmt.Errorf("prepare attempts_ledger batch: %w", err)
	}
	for i, r := range rows {
		if err := batch.Append(
			string(r.Pubkey), r.Source, int8(r.BiasType), int32(r.BiasPosition),
			int32(r.BiasSize), int32(r.SignatureCount), r.Normalized,
			r.WallTimeUs, r.Reductions, r.CompletedAt, int8(r.Outcome),
			int8(r.Curve), int8(r.Algo), r.JobID, r.ErrMsg,
		); err != nil {
			return fmt.Errorf("append attempts_ledger row %d: %w", i, err)
		}
	}
	if err := batch.Send(); err != nil {
		return fmt.Errorf("send attempts_ledger batch: %w", err)
	}
	return nil
}
