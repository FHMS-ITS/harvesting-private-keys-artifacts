-- +goose Up
CREATE TABLE bn.analysis_bias (
    key_id             BIGINT      NOT NULL,
    bias_class         TEXT        NOT NULL,
    bias_size_observed INT,
    shared_pattern     BYTEA,
    igo_multiplier     INT,
    seed_class         TEXT        NOT NULL,
    seed_bias_size     INT,
    computed_at        TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (key_id),
    CONSTRAINT analysis_bias_pubkey_fk
        FOREIGN KEY (key_id) REFERENCES bn.pubkeys (key_id) ON DELETE CASCADE
);

CREATE TABLE bn.analysis_signature_bias (
    key_id      BIGINT      NOT NULL,
    r           BYTEA       NOT NULL,
    msg_hash    BYTEA       NOT NULL,
    biased      BOOLEAN     NOT NULL,
    flipped     BOOLEAN,
    computed_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (key_id, r, msg_hash),
    CONSTRAINT analysis_signature_bias_nonce_fk
        FOREIGN KEY (key_id, r, msg_hash)
        REFERENCES bn.analysis_nonce (key_id, r, msg_hash)
        ON DELETE CASCADE
);

-- +goose Down
DROP TABLE bn.analysis_signature_bias;
DROP TABLE bn.analysis_bias;
