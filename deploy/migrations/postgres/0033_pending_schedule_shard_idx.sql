-- +goose Up
CREATE INDEX IF NOT EXISTS idx_pending_schedule_shard
    ON bn.pending_schedule ((key_id % 64), key_id, source);

-- +goose Down
DROP INDEX IF EXISTS bn.idx_pending_schedule_shard;
