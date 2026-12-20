-- +goose Up
CREATE TABLE bn.pending_schedule (
    key_id BIGINT NOT NULL,
    source TEXT   NOT NULL,
    PRIMARY KEY (key_id, source)
);

-- +goose Down
DROP TABLE bn.pending_schedule;
