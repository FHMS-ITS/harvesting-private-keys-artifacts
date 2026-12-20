-- +goose Up
CREATE TABLE bn.reuse_solver_state (
    component_root BYTEA       NOT NULL PRIMARY KEY,
    edge_count     BIGINT      NOT NULL,
    budget_sig     TEXT        NOT NULL,
    attempted_at   TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- +goose Down
DROP TABLE bn.reuse_solver_state;
