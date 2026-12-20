-- +goose Up

CREATE TABLE bn.experiments (
    id          UUID         PRIMARY KEY DEFAULT gen_random_uuid(),
    name        TEXT         NOT NULL UNIQUE,
    spec        JSONB        NOT NULL,
    created_at  TIMESTAMPTZ  NOT NULL DEFAULT now()
);

CREATE TABLE bn.experiment_jobs (
    experiment_id  UUID    NOT NULL REFERENCES bn.experiments(id) ON DELETE CASCADE,
    pubkey         BYTEA   NOT NULL,
    source         TEXT    NOT NULL,
    job_id         UUID    NOT NULL,
    PRIMARY KEY (experiment_id, job_id)
);

-- +goose Down
DROP TABLE bn.experiment_jobs;
DROP TABLE bn.experiments;
