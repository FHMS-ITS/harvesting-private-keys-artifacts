-- +goose Up

CREATE TABLE bn.sweeps (
    id          UUID         PRIMARY KEY DEFAULT gen_random_uuid(),
    name        TEXT         NOT NULL UNIQUE,
    spec        JSONB        NOT NULL,
    mode        SMALLINT     NOT NULL,
    budget      INT          NOT NULL,
    stride      INT,
    created_at  TIMESTAMPTZ  NOT NULL DEFAULT now(),
    CONSTRAINT sweeps_mode_chk   CHECK (mode IN (1, 2, 3)),
    CONSTRAINT sweeps_budget_chk CHECK (budget >= 1),
    CONSTRAINT sweeps_stride_chk CHECK (
        (mode = 2 AND stride >= 1) OR (mode IN (1, 3) AND stride IS NULL))
);

CREATE TABLE bn.sweep_jobs (
    sweep_id  UUID    NOT NULL REFERENCES bn.sweeps(id) ON DELETE CASCADE,
    pubkey    BYTEA   NOT NULL,
    source    TEXT    NOT NULL,
    job_id    UUID    NOT NULL,
    PRIMARY KEY (sweep_id, job_id)
);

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

-- +goose Down
DROP TABLE bn.sweep_attempts;
DROP TABLE bn.sweep_jobs;
DROP TABLE bn.sweeps;
