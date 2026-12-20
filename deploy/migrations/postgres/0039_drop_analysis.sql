-- +goose Up
DROP TABLE bn.analysis_correlation;
DROP TABLE bn.analysis_correlation_key;
DROP TABLE bn.analysis_signature_bias;
DROP TABLE bn.analysis_bias;
DROP TABLE bn.analysis_nonce;
DROP TABLE bn.pending_analysis;

-- +goose Down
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

CREATE TABLE bn.analysis_correlation (
    key_id             BIGINT      NOT NULL,
    r                  BYTEA       NOT NULL,
    msg_hash           BYTEA       NOT NULL,
    target             TEXT        NOT NULL,
    target_input       TEXT,
    flipped            BOOLEAN     NOT NULL,
    nonce_offset_bits  INT         NOT NULL,
    target_offset_bits INT         NOT NULL,
    length_bits        INT         NOT NULL,
    computed_at        TIMESTAMPTZ NOT NULL DEFAULT now(),
    CONSTRAINT analysis_correlation_identity
        UNIQUE (key_id, r, msg_hash, target, target_input, flipped),
    CONSTRAINT analysis_correlation_nonce_fk
        FOREIGN KEY (key_id, r, msg_hash)
        REFERENCES bn.analysis_nonce (key_id, r, msg_hash)
        ON DELETE CASCADE,
    CONSTRAINT analysis_correlation_len_chk  CHECK (length_bits > 0),
    CONSTRAINT analysis_correlation_noff_chk CHECK (nonce_offset_bits >= 0),
    CONSTRAINT analysis_correlation_toff_chk CHECK (target_offset_bits >= 0)
);

CREATE TABLE bn.analysis_correlation_key (
    key_id      BIGINT      NOT NULL,
    lead_count  INT         NOT NULL,
    computed_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (key_id),
    CONSTRAINT analysis_correlation_key_pubkey_fk
        FOREIGN KEY (key_id) REFERENCES bn.pubkeys (key_id) ON DELETE CASCADE,
    CONSTRAINT analysis_correlation_key_count_chk CHECK (lead_count >= 0)
);
