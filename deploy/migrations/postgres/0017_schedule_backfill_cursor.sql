-- +goose Up
CREATE TABLE bn.schedule_backfill_cursor (
    curve       SMALLINT    NOT NULL,
    algo        SMALLINT    NOT NULL,
    source      TEXT        NOT NULL,
    last_key_id BIGINT      NOT NULL,
    updated_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (curve, algo, source)
);

-- +goose Down
DROP TABLE bn.schedule_backfill_cursor;
