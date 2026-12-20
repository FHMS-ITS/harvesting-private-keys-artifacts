package server

import (
	"context"
	"path"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"google.golang.org/grpc"
	"google.golang.org/grpc/status"
)

type Metrics struct {
	RequestTotal    *prometheus.CounterVec
	RequestDuration *prometheus.HistogramVec
	ValidatorReject *prometheus.CounterVec
}

func NewMetrics(reg prometheus.Registerer) *Metrics {
	m := &Metrics{
		RequestTotal: prometheus.NewCounterVec(
			prometheus.CounterOpts{
				Name: "bn_api_request_total",
				Help: "gRPC requests handled by the ingest API, by method and gRPC status code.",
			},
			[]string{"method", "code"},
		),
		RequestDuration: prometheus.NewHistogramVec(
			prometheus.HistogramOpts{
				Name:    "bn_api_request_duration_seconds",
				Help:    "Duration of gRPC requests handled by the ingest API.",
				Buckets: prometheus.ExponentialBuckets(0.001, 4, 8),
			},
			[]string{"method"},
		),
		ValidatorReject: prometheus.NewCounterVec(
			prometheus.CounterOpts{
				Name: "bn_validator_reject_total",
				Help: "Bundles rejected by the ingest validator, by reason class.",
			},
			[]string{"reason"},
		),
	}
	reg.MustRegister(m.RequestTotal, m.RequestDuration, m.ValidatorReject)
	return m
}

func (m *Metrics) UnaryInterceptor() grpc.UnaryServerInterceptor {
	return func(ctx context.Context, req any, info *grpc.UnaryServerInfo, handler grpc.UnaryHandler) (any, error) {
		start := time.Now()
		resp, err := handler(ctx, req)
		m.record(info.FullMethod, err, time.Since(start))
		return resp, err
	}
}

func (m *Metrics) StreamInterceptor() grpc.StreamServerInterceptor {
	return func(srv any, ss grpc.ServerStream, info *grpc.StreamServerInfo, handler grpc.StreamHandler) error {
		start := time.Now()
		err := handler(srv, ss)
		m.record(info.FullMethod, err, time.Since(start))
		return err
	}
}

func (m *Metrics) record(fullMethod string, err error, d time.Duration) {
	method := path.Base(fullMethod)
	code := status.Code(err).String()
	m.RequestTotal.WithLabelValues(method, code).Inc()
	m.RequestDuration.WithLabelValues(method).Observe(d.Seconds())
}
