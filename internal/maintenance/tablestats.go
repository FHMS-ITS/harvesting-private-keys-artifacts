package maintenance

import (
	"context"
	"fmt"
	"log/slog"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
)

const TableStatsInterval = 30 * time.Second

const tableStatsSQL = `
SELECT rootns.nspname || '.' || root.relname            AS name,
       sum(pg_total_relation_size(c.oid))::bigint        AS bytes,
       sum(GREATEST(c.reltuples, 0)::bigint)::bigint     AS rows
FROM   pg_class c
JOIN   pg_namespace n      ON n.oid = c.relnamespace
JOIN   pg_class root       ON root.oid = COALESCE(pg_partition_root(c.oid), c.oid)
JOIN   pg_namespace rootns ON rootns.oid = root.relnamespace
WHERE  n.nspname = 'bn' AND c.relkind = 'r'
GROUP  BY 1`

func CollectTableStats(ctx context.Context, pool *pgxpool.Pool, m *Metrics) error {
	rows, err := pool.Query(ctx, tableStatsSQL)
	if err != nil {
		return fmt.Errorf("query table stats: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var name string
		var bytes, rowEst int64
		if err := rows.Scan(&name, &bytes, &rowEst); err != nil {
			return fmt.Errorf("scan table stats row: %w", err)
		}
		m.TableBytes.WithLabelValues(name).Set(float64(bytes))
		m.TableRows.WithLabelValues(name).Set(float64(rowEst))
	}
	if err := rows.Err(); err != nil {
		return fmt.Errorf("iterate table stats rows: %w", err)
	}
	return nil
}

func RunTableStatsLoop(ctx context.Context, pool *pgxpool.Pool, interval time.Duration, m *Metrics, log *slog.Logger) {
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	collect := func() {
		if err := CollectTableStats(ctx, pool, m); err != nil {
			if ctx.Err() == nil {
				log.Warn("table-stats collection failed; retrying next tick", "err", err)
				m.TableStatsErrors.Inc()
			}
		}
	}
	collect()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			collect()
		}
	}
}
