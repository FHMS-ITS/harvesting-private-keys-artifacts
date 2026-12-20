# syntax=docker/dockerfile:1.19
FROM rabbitmq:4.3.2-management@sha256:c1e33461287f4c53049ce525575f0df77b2a00a88e2593776afbb6c1489bdb81
COPY <<EOF /etc/rabbitmq/conf.d/90-bn-ae.conf
max_message_size = 536870912
heartbeat = 0
vm_memory_high_watermark.absolute = 640MiB
vm_memory_calculation_strategy = rss
disk_free_limit.absolute = 1GB
management.rates_mode = none
EOF
