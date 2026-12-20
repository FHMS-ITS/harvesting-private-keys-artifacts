-- +goose Up
CREATE INDEX idx_nonce_reuse_members_pubkey ON bn.nonce_reuse_members (pubkey);

-- +goose Down
DROP INDEX bn.idx_nonce_reuse_members_pubkey;
