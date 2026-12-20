-- +goose Up
CREATE TABLE bn.source_stats (
    source      TEXT         PRIMARY KEY,
    signatures  BIGINT       NOT NULL DEFAULT 0,
    keys        BIGINT       NOT NULL DEFAULT 0,
    updated_at  TIMESTAMPTZ  NOT NULL DEFAULT now(),
    CONSTRAINT source_stats_nonneg_chk     CHECK (signatures >= 0 AND keys >= 0),
    CONSTRAINT source_stats_not_pooled_chk CHECK (source <> '@pooled')
);

-- +goose Down
DROP TABLE bn.source_stats;
