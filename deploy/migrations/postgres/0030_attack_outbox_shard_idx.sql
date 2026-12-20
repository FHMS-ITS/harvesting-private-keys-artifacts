-- +goose Up
CREATE INDEX IF NOT EXISTS idx_attack_outbox_shard
    ON bn.attack_outbox ((id % 64), id);

-- +goose Down
DROP INDEX IF EXISTS bn.idx_attack_outbox_shard;
