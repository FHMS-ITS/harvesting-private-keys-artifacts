-- +goose Up
CREATE INDEX idx_keys_recovered
    ON bn.keys (status, pubkey)
    WHERE status > 1;

-- +goose Down
DROP INDEX bn.idx_keys_recovered;
