package server_test

import (
	"context"
	"reflect"
	"sort"
	"testing"

	"github.com/prometheus/client_golang/prometheus"
	dto "github.com/prometheus/client_model/go"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"bn/internal/amqp"
	"bn/internal/cache"
	"bn/internal/ingest/server"
	v1 "bn/schemas/gen/go/biased_nonces/v1"
)

type nopPublisher struct{}

func (nopPublisher) Publish(context.Context, string, []byte) error { return nil }

func (nopPublisher) PublishDeferred(context.Context, string, []byte) (amqp.Confirmation, error) {
	return nopConfirmation{}, nil
}

type nopConfirmation struct{}

func (nopConfirmation) WaitContext(context.Context) (bool, error) { return true, nil }

func emptySources(t *testing.T) *cache.Sources {
	t.Helper()
	s := cache.NewSources(func(context.Context) (map[string]bool, error) {
		return map[string]bool{}, nil
	})
	if err := s.Refresh(context.Background()); err != nil {
		t.Fatalf("sources refresh: %v", err)
	}
	return s
}

func TestSubmitBatchNoBundleIncrementsValidatorReject(t *testing.T) {
	reg := prometheus.NewRegistry()
	m := server.NewMetrics(reg)
	s := server.New(nopPublisher{}, "q", 1, emptySources(t), m)

	_, err := s.SubmitBatch(context.Background(), &v1.SubmitRequest{Bundle: nil})
	if err != nil {
		t.Fatalf("SubmitBatch returned error: %v", err)
	}

	got := counterValue(t, reg, "bn_validator_reject_total", map[string]string{"reason": "no_bundle"})
	if got != 1 {
		t.Errorf("bn_validator_reject_total{reason=no_bundle} = %v, want 1", got)
	}
}

func TestUnaryInterceptorRecordsRequestOutcome(t *testing.T) {
	reg := prometheus.NewRegistry()
	m := server.NewMetrics(reg)
	interceptor := m.UnaryInterceptor()

	okHandler := func(context.Context, any) (any, error) { return &v1.SubmitResponse{}, nil }
	errHandler := func(context.Context, any) (any, error) {
		return nil, status.Error(codes.Unavailable, "broker down")
	}
	info := &grpc.UnaryServerInfo{FullMethod: "/biased_nonces.v1.IngestService/SubmitBatch"}

	if _, err := interceptor(context.Background(), &v1.SubmitRequest{}, info, okHandler); err != nil {
		t.Fatalf("OK handler returned error: %v", err)
	}
	if _, err := interceptor(context.Background(), &v1.SubmitRequest{}, info, errHandler); err == nil {
		t.Fatalf("err handler returned nil err, want non-nil")
	}

	if got := counterValue(t, reg, "bn_api_request_total", map[string]string{"method": "SubmitBatch", "code": "OK"}); got != 1 {
		t.Errorf("OK count = %v, want 1", got)
	}
	if got := counterValue(t, reg, "bn_api_request_total", map[string]string{"method": "SubmitBatch", "code": "Unavailable"}); got != 1 {
		t.Errorf("Unavailable count = %v, want 1", got)
	}
	if count := histogramSampleCount(t, reg, "bn_api_request_duration_seconds", map[string]string{"method": "SubmitBatch"}); count != 2 {
		t.Errorf("duration histogram count = %v, want 2", count)
	}
}

func histogramSampleCount(t *testing.T, reg *prometheus.Registry, name string, labels map[string]string) uint64 {
	t.Helper()
	mfs, err := reg.Gather()
	if err != nil {
		t.Fatalf("gather: %v", err)
	}
	for _, mf := range mfs {
		if mf.GetName() != name {
			continue
		}
		for _, m := range mf.GetMetric() {
			if matchLabels(m.GetLabel(), labels) {
				return m.GetHistogram().GetSampleCount()
			}
		}
	}
	t.Fatalf("metric %q with labels %v not found", name, labels)
	return 0
}

func TestMetricInventoryAndCardinality(t *testing.T) {
	reg := prometheus.NewRegistry()
	m := server.NewMetrics(reg)

	m.RequestTotal.WithLabelValues("SubmitBatch", "OK").Add(0)
	m.RequestDuration.WithLabelValues("SubmitBatch").Observe(0)
	m.ValidatorReject.WithLabelValues("no_bundle").Add(0)

	mfs, err := reg.Gather()
	if err != nil {
		t.Fatalf("gather: %v", err)
	}

	names := make([]string, 0, len(mfs))
	for _, mf := range mfs {
		names = append(names, mf.GetName())
	}
	sort.Strings(names)
	want := []string{
		"bn_api_request_duration_seconds",
		"bn_api_request_total",
		"bn_validator_reject_total",
	}
	if !reflect.DeepEqual(names, want) {
		t.Errorf("api metric inventory drifted:\n got  = %v\n want = %v", names, want)
	}

	forbidden := map[string]bool{
		"pubkey":           true,
		"attack_params_id": true,
		"signature_count":  true,
	}
	for _, mf := range mfs {
		for _, mt := range mf.GetMetric() {
			for _, lp := range mt.GetLabel() {
				if forbidden[lp.GetName()] {
					t.Errorf("metric %q has forbidden high-cardinality label %q",
						mf.GetName(), lp.GetName())
				}
			}
		}
	}
}

func counterValue(t *testing.T, reg *prometheus.Registry, name string, labels map[string]string) float64 {
	t.Helper()
	mfs, err := reg.Gather()
	if err != nil {
		t.Fatalf("gather: %v", err)
	}
	for _, mf := range mfs {
		if mf.GetName() != name {
			continue
		}
		for _, m := range mf.GetMetric() {
			if matchLabels(m.GetLabel(), labels) {
				return m.GetCounter().GetValue()
			}
		}
	}
	t.Fatalf("metric %q with labels %v not found", name, labels)
	return 0
}

func matchLabels(got []*dto.LabelPair, want map[string]string) bool {
	if len(got) != len(want) {
		return false
	}
	for _, lp := range got {
		if want[lp.GetName()] != lp.GetValue() {
			return false
		}
	}
	return true
}
