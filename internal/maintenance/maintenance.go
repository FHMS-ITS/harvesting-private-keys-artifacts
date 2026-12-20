package maintenance

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/prometheus/client_golang/prometheus"
)

var Tables = []string{
	"bn.pending_schedule",
}

const (
	DefaultInterval        = 5 * time.Second
	VacuumThreshold        = 50000
	XminPinnedAgeThreshold = 50_000_000
	PoolConns              = 3
)

type Metrics struct {
	VacuumDuration   *prometheus.HistogramVec
	LastVacuum       *prometheus.GaugeVec
	Errors           *prometheus.CounterVec
	DeadTuples       *prometheus.GaugeVec
	DeadReclaimed    *prometheus.CounterVec
	XminHorizonAge   prometheus.Gauge
	TableBytes       *prometheus.GaugeVec
	TableRows        *prometheus.GaugeVec
	TableStatsErrors prometheus.Counter
}

func NewMetrics(reg prometheus.Registerer) *Metrics {
	m := &Metrics{
		VacuumDuration: prometheus.NewHistogramVec(prometheus.HistogramOpts{
			Name:    "bn_maintenance_vacuum_duration_seconds",
			Help:    "Wall time of a dedicated VACUUM (ANALYZE, INDEX_CLEANUP ON) of a hot queue table.",
			Buckets: prometheus.ExponentialBuckets(0.01, 3, 9),
		}, []string{"table"}),
		LastVacuum: prometheus.NewGaugeVec(prometheus.GaugeOpts{
			Name: "bn_maintenance_last_vacuum_timestamp_seconds",
			Help: "Unix time of the last SUCCESSFUL dedicated vacuum per hot table (staleness ⇒ running but not vacuuming).",
		}, []string{"table"}),
		Errors: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "bn_maintenance_errors_total",
			Help: "Per-table dedicated-maintenance read/vacuum errors.",
		}, []string{"table"}),
		DeadTuples: prometheus.NewGaugeVec(prometheus.GaugeOpts{
			Name: "bn_maintenance_dead_tuples",
			Help: "Per-table dead-tuple estimate observed by the maintainer.",
		}, []string{"table"}),
		DeadReclaimed: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "bn_maintenance_dead_tuples_reclaimed_total",
			Help: "Per-table dead tuples reclaimed by the dedicated vacuum (dead before minus after). Flat while dead_tuples rises ⇒ a VACUUM freeing nothing despite forced INDEX_CLEANUP: a pinned xmin horizon (see xmin_horizon_age) or the vacuum failsafe / cleanup-lock contention, not worker starvation.",
		}, []string{"table"}),
		XminHorizonAge: prometheus.NewGauge(prometheus.GaugeOpts{
			Name: "bn_maintenance_xmin_horizon_age",
			Help: "Age in XIDs of the oldest backend_xmin; a large value pins VACUUM cluster-wide so no vacuum can reclaim recent dead tuples.",
		}),
		TableBytes: prometheus.NewGaugeVec(prometheus.GaugeOpts{
			Name: "bn_pg_table_bytes",
			Help: "Total on-disk size of a bn table (pg_total_relation_size, partition leaves rolled up under their root). Catalog stat, not a count(*).",
		}, []string{"table"}),
		TableRows: prometheus.NewGaugeVec(prometheus.GaugeOpts{
			Name: "bn_pg_table_rows",
			Help: "Approximate row count of a bn table (pg_class.reltuples estimate, partition leaves summed under their root). Not an exact count; never a count(*).",
		}, []string{"table"}),
		TableStatsErrors: prometheus.NewCounter(prometheus.CounterOpts{
			Name: "bn_maintenance_table_stats_errors_total",
			Help: "Catalog-stats collector read failures (stale bn_pg_table_* gauges ⇒ collector up but not collecting).",
		}),
	}
	reg.MustRegister(m.VacuumDuration, m.LastVacuum, m.Errors, m.DeadTuples, m.DeadReclaimed, m.XminHorizonAge,
		m.TableBytes, m.TableRows, m.TableStatsErrors)
	return m
}

func ValidateTables(ctx context.Context, pool *pgxpool.Pool) error {
	for _, table := range Tables {
		var resolved *string
		if err := pool.QueryRow(ctx, "SELECT to_regclass($1)::text", table).Scan(&resolved); err != nil {
			return fmt.Errorf("validate maintenance table %s: %w", table, err)
		}
		if resolved == nil {
			return fmt.Errorf("maintenance table %s does not exist (schema drift?)", table)
		}
	}
	return nil
}

func RunLoop(ctx context.Context, pool *pgxpool.Pool, interval time.Duration, m *Metrics, log *slog.Logger) {
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		Sweep(ctx, pool, VacuumThreshold, m, log)
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

func Sweep(ctx context.Context, pool *pgxpool.Pool, threshold int64, m *Metrics, log *slog.Logger) {
	xminAge, xminAgeOK := int64(0), false
	if age, err := oldestXminAge(ctx, pool); err != nil {
		if ctx.Err() != nil {
			return
		}
		log.Warn("read xmin horizon age failed", "err", err)
	} else {
		xminAge, xminAgeOK = age, true
		m.XminHorizonAge.Set(float64(age))
	}
	for _, table := range Tables {
		if ctx.Err() != nil {
			return
		}
		deadBefore, err := deadTuples(ctx, pool, table)
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			log.Warn("read dead tuples failed", "table", table, "err", err)
			m.Errors.WithLabelValues(table).Inc()
			continue
		}
		m.DeadTuples.WithLabelValues(table).Set(float64(deadBefore))
		if deadBefore < threshold {
			continue
		}
		start := time.Now()
		if _, err := pool.Exec(ctx, "VACUUM (ANALYZE, INDEX_CLEANUP ON) "+table, pgx.QueryExecModeSimpleProtocol); err != nil {
			if errors.Is(err, context.Canceled) || ctx.Err() != nil {
				return
			}
			log.Warn("vacuum failed", "table", table, "err", err)
			m.Errors.WithLabelValues(table).Inc()
			continue
		}
		m.VacuumDuration.WithLabelValues(table).Observe(time.Since(start).Seconds())
		m.LastVacuum.WithLabelValues(table).SetToCurrentTime()

		deadAfter, err := deadTuples(ctx, pool, table)
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			log.Warn("read dead tuples (post-vacuum) failed", "table", table, "err", err)
			m.Errors.WithLabelValues(table).Inc()
			continue
		}
		m.DeadTuples.WithLabelValues(table).Set(float64(deadAfter))
		if reclaimed := deadBefore - deadAfter; reclaimed > 0 {
			m.DeadReclaimed.WithLabelValues(table).Add(float64(reclaimed))
		} else {
			switch {
			case !xminAgeOK:
				log.Warn("vacuum reclaimed no dead tuples; xmin horizon age unavailable (xmin read failed)",
					"table", table, "dead_before", deadBefore, "dead_after", deadAfter)
			case xminAge >= XminPinnedAgeThreshold:
				log.Warn("vacuum reclaimed no dead tuples; xmin horizon pinned",
					"table", table, "dead_before", deadBefore, "dead_after", deadAfter, "xmin_age", xminAge)
			default:
				log.Warn("vacuum reclaimed no dead tuples despite forced index cleanup and no old backend xmin; check vacuum failsafe (XID age near wraparound), cleanup-lock contention, or a replication-slot/prepared-xact horizon pin (not reflected in xmin_age)",
					"table", table, "dead_before", deadBefore, "dead_after", deadAfter, "xmin_age", xminAge)
			}
		}
	}
}

func deadTuples(ctx context.Context, pool *pgxpool.Pool, table string) (int64, error) {
	var dead int64
	if err := pool.QueryRow(ctx,
		"SELECT coalesce(pg_stat_get_dead_tuples($1::regclass), 0)", table).Scan(&dead); err != nil {
		return 0, fmt.Errorf("read dead tuples for %s: %w", table, err)
	}
	return dead, nil
}

func oldestXminAge(ctx context.Context, pool *pgxpool.Pool) (int64, error) {
	var age int64
	if err := pool.QueryRow(ctx,
		"SELECT coalesce(max(age(backend_xmin)), 0) FROM pg_stat_activity WHERE backend_xmin IS NOT NULL").
		Scan(&age); err != nil {
		return 0, fmt.Errorf("read xmin horizon age: %w", err)
	}
	return age, nil
}
