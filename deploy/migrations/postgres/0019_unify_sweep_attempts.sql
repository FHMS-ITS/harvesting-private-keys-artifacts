-- +goose Up

ALTER TABLE bn.attempts
    ADD COLUMN winning_offset BIGINT,
    ADD COLUMN reductions     BIGINT NOT NULL DEFAULT 0;

UPDATE bn.attempts SET winning_offset = 0 WHERE outcome = 1;

UPDATE bn.attempts SET reductions = 1;

ALTER TABLE bn.attempts
    ADD CONSTRAINT attempts_winoff_chk CHECK (
        (outcome = 1 AND winning_offset >= 0) OR (outcome <> 1 AND winning_offset IS NULL));

DROP TABLE bn.sweep_attempts;

-- +goose Down
CREATE TABLE bn.sweep_attempts (
    sweep_id               UUID        NOT NULL REFERENCES bn.sweeps(id) ON DELETE CASCADE,
    pubkey                 BYTEA       NOT NULL,
    source                 TEXT        NOT NULL,
    bias_type              SMALLINT    NOT NULL,
    bias_position          SMALLINT    NOT NULL,
    bias_size              INT         NOT NULL,
    signature_count        INT         NOT NULL,
    normalized             BOOLEAN     NOT NULL,
    job_id                 UUID        NOT NULL,
    curve                  SMALLINT    NOT NULL,
    algo                   SMALLINT    NOT NULL,
    outcome                SMALLINT    NOT NULL,
    windows_tried          INT         NOT NULL,
    winning_offset         BIGINT,
    wall_time_us           BIGINT      NOT NULL,
    completed_at_ms        BIGINT      NOT NULL,
    recovered_private_key  BYTEA,
    error_message          TEXT,
    PRIMARY KEY (sweep_id, pubkey, source, bias_type, bias_position, bias_size, signature_count, normalized),
    CONSTRAINT sweep_attempts_curve_chk         CHECK (curve BETWEEN 1 AND 9),
    CONSTRAINT sweep_attempts_algo_chk          CHECK (algo IN (1, 2, 3)),
    CONSTRAINT sweep_attempts_outcome_chk       CHECK (outcome IN (1, 2, 3)),
    CONSTRAINT sweep_attempts_bias_type_chk     CHECK (bias_type IN (1, 2)),
    CONSTRAINT sweep_attempts_bias_position_chk CHECK (bias_position IN (1, 2) OR bias_position > 1000),
    CONSTRAINT sweep_attempts_bias_size_chk     CHECK (bias_size > 0),
    CONSTRAINT sweep_attempts_sig_count_chk     CHECK (signature_count > 0),
    CONSTRAINT sweep_attempts_windows_chk       CHECK (windows_tried >= 0),
    CONSTRAINT sweep_attempts_winoff_chk        CHECK (
        (outcome = 1 AND winning_offset >= 0) OR (outcome <> 1 AND winning_offset IS NULL))
);

ALTER TABLE bn.attempts DROP CONSTRAINT attempts_winoff_chk;
ALTER TABLE bn.attempts DROP COLUMN reductions;
ALTER TABLE bn.attempts DROP COLUMN winning_offset;
