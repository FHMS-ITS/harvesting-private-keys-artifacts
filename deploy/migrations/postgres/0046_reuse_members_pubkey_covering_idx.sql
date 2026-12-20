-- +goose Up
DROP INDEX bn.idx_nonce_reuse_members_pubkey;
CREATE INDEX idx_nonce_reuse_members_pubkey ON bn.nonce_reuse_members (pubkey, curve, r);

-- +goose Down
DROP INDEX bn.idx_nonce_reuse_members_pubkey;
CREATE INDEX idx_nonce_reuse_members_pubkey ON bn.nonce_reuse_members (pubkey);
