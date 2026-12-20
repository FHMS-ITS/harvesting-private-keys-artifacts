CREATE DATABASE IF NOT EXISTS bn;

CREATE TABLE bn.attempts_ledger
(
    pubkey            String,
    source            LowCardinality(String),
    bias_type         Int8,
    bias_position     Int32,
    bias_size         Int32,
    signature_count   Int32,
    normalized        Bool,

    wall_time_us      SimpleAggregateFunction(sum, Int64),
    reductions        SimpleAggregateFunction(sum, Int64),

    completed_at_ms   SimpleAggregateFunction(max, Int64),
    outcome           SimpleAggregateFunction(min, Int8),

    curve             SimpleAggregateFunction(any, Int8),
    algo              SimpleAggregateFunction(any, Int8),
    job_id            SimpleAggregateFunction(anyLast, UUID),
    error_message     SimpleAggregateFunction(anyLast, Nullable(String))
)
ENGINE = AggregatingMergeTree
ORDER BY (pubkey, source, bias_type, bias_position, bias_size, signature_count, normalized);
