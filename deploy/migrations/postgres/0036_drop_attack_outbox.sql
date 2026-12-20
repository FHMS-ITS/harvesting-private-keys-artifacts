-- +goose Up
DROP TABLE bn.attack_outbox;

-- +goose Down
CREATE TABLE bn.attack_outbox (
    id             BIGSERIAL    PRIMARY KEY,
    pubkey         BYTEA        NOT NULL,
    payload_proto  BYTEA        NOT NULL,
    scheduled_at   TIMESTAMPTZ  NOT NULL DEFAULT now(),
    job_id         UUID         NOT NULL,
    key_id         BIGINT       NOT NULL,
    source         TEXT         NOT NULL,
    fetch_count    INT          NOT NULL,
    window_end_seqs BIGINT[],
    CONSTRAINT attack_outbox_fetch_count_chk CHECK (fetch_count > 0 AND fetch_count <= 1024)
);

CREATE INDEX idx_outbox_pubkey ON bn.attack_outbox (pubkey);

CREATE INDEX idx_attack_outbox_shard ON bn.attack_outbox ((id % 64), id);

ALTER TABLE bn.attack_outbox SET (
    autovacuum_vacuum_scale_factor = 0.0,
    autovacuum_vacuum_threshold    = 1000,
    autovacuum_vacuum_cost_delay   = 0
);
