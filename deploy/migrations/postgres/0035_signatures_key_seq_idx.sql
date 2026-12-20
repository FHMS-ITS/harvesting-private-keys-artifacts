-- +goose Up
CREATE INDEX IF NOT EXISTS idx_signatures_key_seq
    ON bn.signatures (key_id, ingest_seq);

-- +goose Down
DROP INDEX IF EXISTS bn.idx_signatures_key_seq;
