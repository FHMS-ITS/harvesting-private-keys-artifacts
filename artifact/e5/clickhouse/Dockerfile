# syntax=docker/dockerfile:1.19
FROM clickhouse/clickhouse-server:24.8.14.39@sha256:1ffa82edee000a42c09313bd9f1293d94c570aee74babc1b3ca9983a35fa597b
COPY deploy/clickhouse/config.d/logs-ttl.xml /etc/clickhouse-server/config.d/logs-ttl.xml
COPY <<EOF /etc/clickhouse-server/config.d/memory.xml
<clickhouse>
    <max_server_memory_usage>1610612736</max_server_memory_usage>
    <mark_cache_size>268435456</mark_cache_size>
</clickhouse>
EOF
