package telemetry_test

import (
	"context"
	"io"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"

	"bn/internal/telemetry"

	"github.com/prometheus/client_golang/prometheus"
)

func TestListenerExposesRegisteredCounter(t *testing.T) {
	reg := telemetry.NewRegistry()
	counter := prometheus.NewCounter(prometheus.CounterOpts{
		Name: "bn_test_tracer_total",
		Help: "tracer-bullet counter",
	})
	reg.MustRegister(counter)
	counter.Inc()

	addr := freeAddr(t)
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)

	errCh := make(chan error, 1)
	go func() { errCh <- telemetry.ListenAndServe(ctx, addr, reg) }()

	body := waitAndScrape(t, addr, 2*time.Second)
	if !strings.Contains(body, "bn_test_tracer_total 1") {
		t.Fatalf("counter not in scrape:\n%s", body)
	}
}

func TestRegistryIncludesStandardCollectors(t *testing.T) {
	reg := telemetry.NewRegistry()
	addr := freeAddr(t)
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	go func() { _ = telemetry.ListenAndServe(ctx, addr, reg) }()

	body := waitAndScrape(t, addr, 2*time.Second)
	for _, name := range []string{
		"process_cpu_seconds_total",
		"process_start_time_seconds",
		"go_goroutines",
		"go_memstats_alloc_bytes",
	} {
		if !strings.Contains(body, name) {
			t.Errorf("missing collector metric %q in scrape", name)
		}
	}
}

func TestProcessLabelsAppliedToWrappedRegistry(t *testing.T) {
	reg := telemetry.NewRegistry()
	labels := telemetry.ProcessLabels("bn-api", "v0.1.0", "host-1")
	wrapped := prometheus.WrapRegistererWith(labels, reg)

	c := prometheus.NewCounter(prometheus.CounterOpts{
		Name: "bn_test_labels_total",
		Help: "labels test",
	})
	wrapped.MustRegister(c)
	c.Inc()

	addr := freeAddr(t)
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	go func() { _ = telemetry.ListenAndServe(ctx, addr, reg) }()

	body := waitAndScrape(t, addr, 2*time.Second)
	const want = `bn_test_labels_total{binary="bn-api",instance="host-1",version="v0.1.0"} 1`
	if !strings.Contains(body, want) {
		t.Fatalf("expected scrape to contain %q, got:\n%s", want, body)
	}
}

func TestListenerExitsOnContextCancel(t *testing.T) {
	reg := telemetry.NewRegistry()
	addr := freeAddr(t)
	ctx, cancel := context.WithCancel(context.Background())

	errCh := make(chan error, 1)
	go func() { errCh <- telemetry.ListenAndServe(ctx, addr, reg) }()

	_ = waitAndScrape(t, addr, 2*time.Second)

	cancel()

	select {
	case err := <-errCh:
		if err != nil {
			t.Fatalf("ListenAndServe returned %v after ctx cancel, want nil", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("ListenAndServe did not return within 2s of ctx cancel")
	}

	if _, err := http.Get("http://" + addr + "/metrics"); err == nil {
		t.Fatal("expected connection error after shutdown, got nil")
	}
}

func freeAddr(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("net.Listen: %v", err)
	}
	addr := ln.Addr().String()
	if err := ln.Close(); err != nil {
		t.Fatalf("ln.Close: %v", err)
	}
	return addr
}

func waitAndScrape(t *testing.T, addr string, timeout time.Duration) string {
	t.Helper()
	deadline := time.Now().Add(timeout)
	var lastErr error
	for time.Now().Before(deadline) {
		resp, err := http.Get("http://" + addr + "/metrics")
		if err == nil {
			defer resp.Body.Close()
			if resp.StatusCode != http.StatusOK {
				t.Fatalf("/metrics returned status %d", resp.StatusCode)
			}
			body, err := io.ReadAll(resp.Body)
			if err != nil {
				t.Fatalf("read body: %v", err)
			}
			return string(body)
		}
		lastErr = err
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("listener never accepted within %s: %v", timeout, lastErr)
	return ""
}
