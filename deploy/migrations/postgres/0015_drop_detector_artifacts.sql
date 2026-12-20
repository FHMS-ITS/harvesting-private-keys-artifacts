-- +goose Up
DROP INDEX bn.idx_signatures_received_at;
DROP INDEX bn.idx_signatures_r;
DROP TABLE bn.reuse_cursor;

-- +goose Down
CREATE TABLE bn.reuse_cursor (
    singleton        BOOLEAN     PRIMARY KEY DEFAULT TRUE,
    last_received_at TIMESTAMPTZ NOT NULL,
    CONSTRAINT reuse_cursor_singleton_chk CHECK (singleton)
);
INSERT INTO bn.reuse_cursor (singleton, last_received_at) VALUES (TRUE, 'epoch');

CREATE INDEX idx_signatures_r ON bn.signatures (r, key_id);

CREATE INDEX idx_signatures_received_at ON bn.signatures (received_at);
