-- +goose Up
DROP TABLE bn.pending_jobs;

-- +goose Down
CREATE TABLE bn.pending_jobs (
    job_id              UUID        PRIMARY KEY,
    origin_received_at  TIMESTAMPTZ NOT NULL
) WITH (
    fillfactor = 70,
    autovacuum_vacuum_scale_factor = 0.0,
    autovacuum_vacuum_threshold = 1000,
    autovacuum_vacuum_cost_delay = 0
);

CREATE INDEX idx_pending_jobs_origin ON bn.pending_jobs (origin_received_at);
