package openintel

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"

	bnv1 "bn/schemas/gen/go/biased_nonces/v1"

	"github.com/prometheus/client_golang/prometheus/testutil"
)

func sigBundle(tag byte, nsigs int) *bnv1.Bundle {
	return &bnv1.Bundle{Pubkey: []byte{tag}, Source: "dnssec", Signatures: make([]*bnv1.Signature, nsigs)}
}

func TestMetrics_SharedPotSinkUpdatesGaugeAndCounter(t *testing.T) {
	m := NewMetrics()
	sink := m.SharedPotSink()

	sink.SetDegraded(true)
	if got := testutil.ToFloat64(m.sharedPotDegraded); got != 1 {
		t.Fatalf("degraded gauge = %v, want 1", got)
	}
	sink.SetDegraded(false)
	if got := testutil.ToFloat64(m.sharedPotDegraded); got != 0 {
		t.Fatalf("degraded gauge = %v, want 0 after clear", got)
	}
	sink.IncStoreErrors()
	sink.IncStoreErrors()
	if got := testutil.ToFloat64(m.sharedPotStoreErrors); got != 2 {
		t.Fatalf("store errors = %v, want 2", got)
	}
}

func TestMetrics_WrapSinkCountsSuccessfulBundlesAndSigs(t *testing.T) {
	m := NewMetrics()
	inner := &RecordingSubmitSink{}
	sink := m.WrapSink(inner)

	if err := sink.Submit(context.Background(), sigBundle(1, 3)); err != nil {
		t.Fatal(err)
	}
	if err := sink.Submit(context.Background(), sigBundle(2, 5)); err != nil {
		t.Fatal(err)
	}
	if got := testutil.ToFloat64(m.bundlesSubmitted); got != 2 {
		t.Fatalf("bundles submitted = %v, want 2", got)
	}
	if got := testutil.ToFloat64(m.sigsSubmitted); got != 8 {
		t.Fatalf("sigs submitted = %v, want 8 (3+5)", got)
	}
	if n := len(inner.Bundles()); n != 2 {
		t.Fatalf("inner saw %d bundles, want 2", n)
	}
}

func TestMetrics_WrapSinkDoesNotCountFailedSubmit(t *testing.T) {
	m := NewMetrics()
	inner := &RecordingSubmitSink{}
	inner.SetSubmitErr(errors.New("boom"))
	sink := m.WrapSink(inner)

	if err := sink.Submit(context.Background(), sigBundle(1, 4)); err == nil {
		t.Fatal("a failing inner Submit must propagate")
	}
	if got := testutil.ToFloat64(m.bundlesSubmitted); got != 0 {
		t.Fatalf("bundles submitted = %v, want 0 (submit failed)", got)
	}
	if got := testutil.ToFloat64(m.sigsSubmitted); got != 0 {
		t.Fatalf("sigs submitted = %v, want 0 (submit failed)", got)
	}
}

func TestMetrics_ServeExposesMetricsAnd404s(t *testing.T) {
	m := NewMetrics()
	m.WrapSink(&RecordingSubmitSink{})
	m.bundlesSubmitted.Add(7)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("bind ephemeral port: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- m.Serve(ctx, ln) }()
	t.Cleanup(func() {
		cancel()
		select {
		case err := <-done:
			if err != nil {
				t.Errorf("Serve returned %v, want nil on ctx cancel", err)
			}
		case <-time.After(2 * time.Second):
			t.Error("Serve did not shut down within 2s of ctx cancel")
		}
	})

	base := "http://" + ln.Addr().String()
	body, status := httpGet(t, base+"/metrics")
	if status != http.StatusOK {
		t.Fatalf("/metrics status = %d, want 200", status)
	}
	if !strings.Contains(body, "openintel_extractor_bundles_submitted_total 7") {
		t.Fatalf("/metrics body missing counter value:\n%s", body)
	}
	_, status = httpGet(t, base+"/not-metrics")
	if status != http.StatusNotFound {
		t.Fatalf("/not-metrics status = %d, want 404", status)
	}
}

func httpGet(t *testing.T, url string) (string, int) {
	t.Helper()
	resp, err := http.Get(url)
	if err != nil {
		t.Fatalf("GET %s: %v", url, err)
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read body: %v", err)
	}
	return string(b), resp.StatusCode
}
