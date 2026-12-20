package telemetry_test

import (
	"context"
	"reflect"
	"sort"
	"sync/atomic"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"

	"bn/internal/telemetry"
)

func TestPGPoolMetricsUpdateSetsGauges(t *testing.T) {
	reg := prometheus.NewRegistry()
	m := telemetry.NewPGPoolMetrics(reg)

	m.Update(telemetry.PGPoolSample{InUse: 3, Max: 10, EmptyAcquireCount: 7})

	if got := simpleMetricValue(t, reg, "bn_pg_pool_in_use"); got != 3 {
		t.Errorf("bn_pg_pool_in_use = %v, want 3", got)
	}
	if got := simpleMetricValue(t, reg, "bn_pg_pool_max"); got != 10 {
		t.Errorf("bn_pg_pool_max = %v, want 10", got)
	}
	if got := simpleMetricValue(t, reg, "bn_pg_pool_wait_total"); got != 7 {
		t.Errorf("bn_pg_pool_wait_total = %v, want 7", got)
	}
}

func TestPGPoolMetricsWaitCounterAccumulatesDeltas(t *testing.T) {
	reg := prometheus.NewRegistry()
	m := telemetry.NewPGPoolMetrics(reg)

	m.Update(telemetry.PGPoolSample{InUse: 3, Max: 10, EmptyAcquireCount: 7})
	m.Update(telemetry.PGPoolSample{InUse: 2, Max: 10, EmptyAcquireCount: 12})

	if got := simpleMetricValue(t, reg, "bn_pg_pool_wait_total"); got != 12 {
		t.Errorf("bn_pg_pool_wait_total = %v, want 12 (cumulative, not summed)", got)
	}
	if got := simpleMetricValue(t, reg, "bn_pg_pool_in_use"); got != 2 {
		t.Errorf("bn_pg_pool_in_use = %v, want 2 (latest sample)", got)
	}
}

func TestSamplePGPoolPollsUntilCancel(t *testing.T) {
	reg := prometheus.NewRegistry()
	m := telemetry.NewPGPoolMetrics(reg)

	var calls int64
	sampled := make(chan struct{}, 64)
	sample := func() telemetry.PGPoolSample {
		n := atomic.AddInt64(&calls, 1)
		sampled <- struct{}{}
		return telemetry.PGPoolSample{InUse: 4, Max: 8, EmptyAcquireCount: n}
	}

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		telemetry.SamplePGPool(ctx, m, time.Millisecond, sample)
		close(done)
	}()

	for i := 0; i < 3; i++ {
		select {
		case <-sampled:
		case <-time.After(2 * time.Second):
			t.Fatal("SamplePGPool did not call sample() three times within 2s")
		}
	}
	cancel()

	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("SamplePGPool did not return within 2s of ctx cancel")
	}

	if got := simpleMetricValue(t, reg, "bn_pg_pool_in_use"); got != 4 {
		t.Errorf("bn_pg_pool_in_use = %v, want 4", got)
	}
	if got := simpleMetricValue(t, reg, "bn_pg_pool_max"); got != 8 {
		t.Errorf("bn_pg_pool_max = %v, want 8", got)
	}
	if got := simpleMetricValue(t, reg, "bn_pg_pool_wait_total"); got < 3 {
		t.Errorf("bn_pg_pool_wait_total = %v, want >= 3 (one per sample)", got)
	}
}

func TestPGPoolMetricInventoryAndCardinality(t *testing.T) {
	reg := prometheus.NewRegistry()
	m := telemetry.NewPGPoolMetrics(reg)
	m.Update(telemetry.PGPoolSample{InUse: 0, Max: 0, EmptyAcquireCount: 0})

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
		"bn_pg_pool_in_use",
		"bn_pg_pool_max",
		"bn_pg_pool_wait_total",
	}
	if !reflect.DeepEqual(names, want) {
		t.Errorf("PG pool metric inventory drifted:\n got  = %v\n want = %v", names, want)
	}

	for _, mf := range mfs {
		for _, mt := range mf.GetMetric() {
			if len(mt.GetLabel()) != 0 {
				t.Errorf("metric %q carries labels %v; PG pool metrics must be label-free",
					mf.GetName(), mt.GetLabel())
			}
		}
	}
}

func simpleMetricValue(t *testing.T, reg *prometheus.Registry, name string) float64 {
	t.Helper()
	mfs, err := reg.Gather()
	if err != nil {
		t.Fatalf("gather: %v", err)
	}
	for _, mf := range mfs {
		if mf.GetName() != name {
			continue
		}
		mt := mf.GetMetric()[0]
		switch {
		case mt.GetGauge() != nil:
			return mt.GetGauge().GetValue()
		case mt.GetCounter() != nil:
			return mt.GetCounter().GetValue()
		}
	}
	t.Fatalf("metric %q not found", name)
	return 0
}
