CREATE TABLE IF NOT EXISTS bn.attempts_backfill_baseline
(
    source              LowCardinality(String),
    baseline_wall       Int64,
    baseline_reductions Int64
)
ENGINE = MergeTree
ORDER BY source;

CREATE TABLE IF NOT EXISTS bn.attempts_backfill_status
(
    status LowCardinality(String)
)
ENGINE = MergeTree
ORDER BY status;
