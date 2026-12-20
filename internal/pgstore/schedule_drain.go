package pgstore

import (
	"context"
	"fmt"
	"log/slog"

	"github.com/jackc/pgx/v5"
)

func (s *Store) ListenSchedule(ctx context.Context, log *slog.Logger) (*NotifyDoorbell, error) {
	return s.Listen(ctx, "schedule", log)
}

func enqueuePendingSchedule(ctx context.Context, tx pgx.Tx, keyID int64, sources []string) error {
	if len(sources) == 0 {
		return nil
	}
	if _, err := tx.Exec(ctx, `
		INSERT INTO bn.pending_schedule (key_id, source)
		SELECT $1, u.source FROM unnest($2::text[]) AS u(source)
		ON CONFLICT (key_id, source) DO NOTHING`, keyID, sources); err != nil {
		return fmt.Errorf("enqueue pending_schedule (key_id=%d): %w", keyID, err)
	}
	return nil
}

type ScheduleCrossings map[string]int

const PendingScheduleShardModulus = 64
