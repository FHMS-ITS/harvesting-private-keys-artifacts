package openintel

import (
	"context"
	"errors"
	"net"
	"net/http"

	bnv1 "bn/schemas/gen/go/biased_nonces/v1"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promhttp"

	"openintel_extractor/pace"
)

type Metrics struct {
	reg *prometheus.Registry

	sigsSubmitted    prometheus.Counter
	bundlesSubmitted prometheus.Counter

	sharedPotDegraded    prometheus.Gauge
	sharedPotStoreErrors prometheus.Counter
}

func NewMetrics() *Metrics {
	m := &Metrics{
		reg: prometheus.NewRegistry(),
		sigsSubmitted: prometheus.NewCounter(prometheus.CounterOpts{
			Name: "openintel_extractor_signatures_submitted_total",
			Help: "DNSSEC signatures verified and submitted to bn api; rate() is sigs/s.",
		}),
		bundlesSubmitted: prometheus.NewCounter(prometheus.CounterOpts{
			Name: "openintel_extractor_bundles_submitted_total",
			Help: "Per-pubkey Bundles submitted to bn api (one DNSKEY each); rate() is keys/s.",
		}),
		sharedPotDegraded: prometheus.NewGauge(prometheus.GaugeOpts{
			Name: "openintel_extractor_shared_pot_degraded",
			Help: "1 while the shared-pot Redis is unreachable/unseeded (fail-closed ⇒ paused, fail-open ⇒ uncapped), else 0.",
		}),
		sharedPotStoreErrors: prometheus.NewCounter(prometheus.CounterOpts{
			Name: "openintel_extractor_shared_pot_store_errors_total",
			Help: "Shared-pot store errors observed (transient + fatal).",
		}),
	}
	m.reg.MustRegister(m.sigsSubmitted, m.bundlesSubmitted, m.sharedPotDegraded, m.sharedPotStoreErrors)
	return m
}

func (m *Metrics) Registry() *prometheus.Registry { return m.reg }

func (m *Metrics) SharedPotSink() pace.MetricsSink { return &sharedPotSink{m: m} }

func (m *Metrics) WrapSink(inner SubmitSink) SubmitSink { return &metricsSink{m: m, inner: inner} }

func (m *Metrics) Serve(ctx context.Context, ln net.Listener) error {
	mux := http.NewServeMux()
	mux.Handle("/metrics", promhttp.HandlerFor(m.reg, promhttp.HandlerOpts{Registry: m.reg}))
	srv := &http.Server{Handler: mux}
	errCh := make(chan error, 1)
	go func() { errCh <- srv.Serve(ln) }()
	select {
	case <-ctx.Done():
		return srv.Shutdown(context.Background())
	case err := <-errCh:
		if errors.Is(err, http.ErrServerClosed) {
			return nil
		}
		return err
	}
}

type sharedPotSink struct{ m *Metrics }

func (s *sharedPotSink) SetDegraded(degraded bool) {
	if degraded {
		s.m.sharedPotDegraded.Set(1)
	} else {
		s.m.sharedPotDegraded.Set(0)
	}
}

func (s *sharedPotSink) IncStoreErrors() { s.m.sharedPotStoreErrors.Inc() }

type metricsSink struct {
	m     *Metrics
	inner SubmitSink
}

func (s *metricsSink) Submit(ctx context.Context, b *bnv1.Bundle) error {
	if err := s.inner.Submit(ctx, b); err != nil {
		return err
	}
	s.m.bundlesSubmitted.Inc()
	s.m.sigsSubmitted.Add(float64(len(b.Signatures)))
	return nil
}

func (s *metricsSink) Checkpoint() error { return s.inner.Checkpoint() }

func (s *metricsSink) Close() error { return s.inner.Close() }
