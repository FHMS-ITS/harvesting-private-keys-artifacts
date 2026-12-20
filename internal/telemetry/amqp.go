package telemetry

import (
	"context"
	"time"

	"github.com/prometheus/client_golang/prometheus"
)

const amqpSampleInterval = 5 * time.Second

type ConnState interface {
	Connected() bool
	Reconnects() uint64
}

type AMQPMetrics struct {
	Connected      prometheus.Gauge
	ReconnectTotal prometheus.Counter

	lastReconnects uint64
}

func NewAMQPMetrics(reg prometheus.Registerer) *AMQPMetrics {
	m := &AMQPMetrics{
		Connected: prometheus.NewGauge(prometheus.GaugeOpts{
			Name: "bn_amqp_connected",
			Help: "1 when every RabbitMQ connection this process holds is live, 0 when any is reconnecting.",
		}),
		ReconnectTotal: prometheus.NewCounter(prometheus.CounterOpts{
			Name: "bn_amqp_reconnects_total",
			Help: "Cumulative successful RabbitMQ reconnects across this process's connections.",
		}),
	}
	reg.MustRegister(m.Connected, m.ReconnectTotal)
	return m
}

type AMQPSample struct {
	AllConnected bool
	Reconnects   uint64
}

func (m *AMQPMetrics) Update(s AMQPSample) {
	if s.AllConnected {
		m.Connected.Set(1)
	} else {
		m.Connected.Set(0)
	}
	if s.Reconnects > m.lastReconnects {
		m.ReconnectTotal.Add(float64(s.Reconnects - m.lastReconnects))
		m.lastReconnects = s.Reconnects
	}
}

func SampleAMQP(ctx context.Context, m *AMQPMetrics, interval time.Duration, sample func() AMQPSample) {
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

func StartAMQPGauges(ctx context.Context, reg prometheus.Registerer, conns ...ConnState) {
	m := NewAMQPMetrics(reg)
	go SampleAMQP(ctx, m, amqpSampleInterval, func() AMQPSample {
		all := len(conns) > 0
		var total uint64
		for _, c := range conns {
			if !c.Connected() {
				all = false
			}
			total += c.Reconnects()
		}
		return AMQPSample{AllConnected: all, Reconnects: total}
	})
}
