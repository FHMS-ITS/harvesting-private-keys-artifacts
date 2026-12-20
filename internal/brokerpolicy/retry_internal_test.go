package brokerpolicy

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

func TestEnsureRetriesUntilMgmtReady(t *testing.T) {
	orig := readyRetryInterval
	readyRetryInterval = 5 * time.Millisecond
	t.Cleanup(func() { readyRetryInterval = orig })

	var attempts atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if attempts.Add(1) <= 2 {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		w.WriteHeader(http.StatusCreated)
	}))
	defer srv.Close()

	if err := EnsureAttackScheduledCap(context.Background(), srv.URL, "u", "p", 1); err != nil {
		t.Fatalf("EnsureAttackScheduledCap = %v; want success after 2 retries", err)
	}
	if got := attempts.Load(); got != 3 {
		t.Fatalf("attempts = %d; want 3 (two 503s then success)", got)
	}
}

func TestEnsureFailsLoudWhenNeverReady(t *testing.T) {
	orig := readyRetryInterval
	readyRetryInterval = 5 * time.Millisecond
	t.Cleanup(func() { readyRetryInterval = orig })

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer srv.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 40*time.Millisecond)
	defer cancel()
	if err := EnsureAttackScheduledCap(ctx, srv.URL, "u", "p", 1); err == nil {
		t.Fatal("EnsureAttackScheduledCap against a never-ready broker = nil; want a deadline error")
	}
}

func TestEnsureDoesNotRetry4xx(t *testing.T) {
	orig := readyRetryInterval
	readyRetryInterval = 5 * time.Millisecond
	t.Cleanup(func() { readyRetryInterval = orig })

	var attempts atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		attempts.Add(1)
		w.WriteHeader(http.StatusUnauthorized)
	}))
	defer srv.Close()

	if err := EnsureAttackScheduledCap(context.Background(), srv.URL, "u", "p", 1); err == nil {
		t.Fatal("EnsureAttackScheduledCap on 401 = nil; want an error")
	}
	if got := attempts.Load(); got != 1 {
		t.Fatalf("attempts = %d; want 1 (4xx must not retry)", got)
	}
}
