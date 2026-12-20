package telemetry

import (
	"context"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/prometheus/client_golang/prometheus"
)

const pgPoolSampleInterval = 5 * time.Second

type PGPoolMetrics struct {
	InUse     prometheus.Gauge
	Max       prometheus.Gauge
	WaitTotal prometheus.Counter

	lastWait int64
}

func NewPGPoolMetrics(reg prometheus.Registerer) *PGPoolMetrics {
	m := &PGPoolMetrics{
		InUse: prometheus.NewGauge(prometheus.GaugeOpts{
			Name: "bn_pg_pool_in_use",
			Help: "Connections currently acquired from the pgx pool (Stat().AcquiredConns()).",
		}),
		Max: prometheus.NewGauge(prometheus.GaugeOpts{
			Name: "bn_pg_pool_max",
			Help: "Maximum size of the pgx pool (Stat().MaxConns()).",
		}),
		WaitTotal: prometheus.NewCounter(prometheus.CounterOpts{
			Name: "bn_pg_pool_wait_total",
			Help: "Cumulative acquires that had to wait for a connection because the pool was empty (Stat().EmptyAcquireCount()).",
		}),
	}
	reg.MustRegister(m.InUse, m.Max, m.WaitTotal)
	return m
}

type PGPoolSample struct {
	InUse             int32
	Max               int32
	EmptyAcquireCount int64
}

func (m *PGPoolMetrics) Update(s PGPoolSample) {
	m.InUse.Set(float64(s.InUse))
	m.Max.Set(float64(s.Max))
	if s.EmptyAcquireCount > m.lastWait {
		m.WaitTotal.Add(float64(s.EmptyAcquireCount - m.lastWait))
		m.lastWait = s.EmptyAcquireCount
	}
}

func SamplePGPool(ctx context.Context, m *PGPoolMetrics, interval time.Duration, sample func() PGPoolSample) {
	m.Update(sample())
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			m.Update(sample())
		}
	}
}

func StartPGPoolGauges(ctx context.Context, reg prometheus.Registerer, pool *pgxpool.Pool) {
	m := NewPGPoolMetrics(reg)
	go SamplePGPool(ctx, m, pgPoolSampleInterval, func() PGPoolSample {
		st := pool.Stat()
		return PGPoolSample{
			InUse:             st.AcquiredConns(),
			Max:               st.MaxConns(),
			EmptyAcquireCount: st.EmptyAcquireCount(),
		}
	})
}
