-- +goose Up
DROP TABLE bn.sweep_jobs;
DROP TABLE bn.sweeps;

-- +goose Down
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
