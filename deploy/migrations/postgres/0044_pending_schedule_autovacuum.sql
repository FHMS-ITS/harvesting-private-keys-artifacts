-- +goose Up
ALTER TABLE bn.pending_schedule SET (
    autovacuum_vacuum_scale_factor = 0.0,
    autovacuum_vacuum_threshold    = 1000,
    autovacuum_vacuum_cost_delay   = 0,
    fillfactor                     = 70
);

-- +goose Down
ALTER TABLE bn.pending_schedule RESET (
    autovacuum_vacuum_scale_factor,
    autovacuum_vacuum_threshold,
    autovacuum_vacuum_cost_delay,
    fillfactor
);
