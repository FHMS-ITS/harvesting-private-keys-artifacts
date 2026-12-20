package telemetry

import (
	"testing"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/testutil"
)

func TestAMQPMetricsUpdate(t *testing.T) {
	reg := prometheus.NewRegistry()
	m := NewAMQPMetrics(reg)

	m.Update(AMQPSample{AllConnected: false, Reconnects: 0})
	if got := testutil.ToFloat64(m.Connected); got != 0 {
		t.Fatalf("connected gauge after disconnected sample = %v, want 0", got)
	}

	m.Update(AMQPSample{AllConnected: true, Reconnects: 0})
	if got := testutil.ToFloat64(m.Connected); got != 1 {
		t.Fatalf("connected gauge after connected sample = %v, want 1", got)
	}

	m.Update(AMQPSample{AllConnected: true, Reconnects: 3})
	if got := testutil.ToFloat64(m.ReconnectTotal); got != 3 {
		t.Fatalf("reconnect total after first count = %v, want 3", got)
	}

	m.Update(AMQPSample{AllConnected: true, Reconnects: 5})
	if got := testutil.ToFloat64(m.ReconnectTotal); got != 5 {
		t.Fatalf("reconnect total after delta = %v, want 5", got)
	}

	m.Update(AMQPSample{AllConnected: false, Reconnects: 5})
	if got := testutil.ToFloat64(m.ReconnectTotal); got != 5 {
		t.Fatalf("reconnect total after flat sample = %v, want 5 (no double count)", got)
	}
	if got := testutil.ToFloat64(m.Connected); got != 0 {
		t.Fatalf("connected gauge after re-disconnect = %v, want 0", got)
	}
}
