-- +goose Up
CREATE TABLE bn.analysis_nonce (
    key_id      BIGINT      NOT NULL,
    r           BYTEA       NOT NULL,
    msg_hash    BYTEA       NOT NULL,
    k           BYTEA       NOT NULL,
    computed_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (key_id, r, msg_hash),
    CONSTRAINT analysis_nonce_signature_fk
        FOREIGN KEY (key_id, r, msg_hash)
        REFERENCES bn.signatures (key_id, r, msg_hash)
        ON DELETE CASCADE
);

CREATE TABLE bn.pending_analysis (
    key_id      BIGINT      NOT NULL,
    enqueued_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (key_id)
);

-- +goose Down
DROP TABLE bn.pending_analysis;
DROP TABLE bn.analysis_nonce;
