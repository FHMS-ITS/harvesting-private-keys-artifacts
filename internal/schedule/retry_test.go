package schedule

import (
	"context"
	"errors"
	"reflect"
	"testing"
	"time"

	"bn/internal/dispatch"
	"bn/internal/schedqueue"
)

type reportNackedSink struct {
	nacked [][][]byte
	err    error
	calls  [][][]byte
	shards []string
}

func (s *reportNackedSink) PublishBatchReportNacked(_ context.Context, queue string, bodies [][]byte) ([][]byte, error) {
	i := len(s.calls)
	s.calls = append(s.calls, bodies)
	s.shards = append(s.shards, queue)
	if s.err != nil {
		return nil, s.err
	}
	if i < len(s.nacked) {
		return s.nacked[i], nil
	}
	return nil, nil
}

type alwaysNackSink struct{ calls int }

func (a *alwaysNackSink) PublishBatchReportNacked(_ context.Context, _ string, bodies [][]byte) ([][]byte, error) {
	a.calls++
	return bodies, nil
}

func clearProbe(string) (int, error) { return 0, nil }

func newTestPublisher(t *testing.T, sink nackReportingSink, probe func(string) (int, error), maxReady, maxDampedPolls int, poll time.Duration) *backpressurePublisher {
	t.Helper()
	gate, err := dispatch.NewCapGate(probe, maxReady, time.Microsecond)
	if err != nil {
		t.Fatalf("NewCapGate: %v", err)
	}
	return newBackpressurePublisher(sink, schedqueue.NewRoundRobin(schedqueue.ScheduledBase, 3, 0), 3, gate, poll, maxDampedPolls)
}

func bodies(ss ...string) [][]byte {
	b := make([][]byte, len(ss))
	for i, s := range ss {
		b[i] = []byte(s)
	}
	return b
}

func TestBackpressureRepublishesOnlyNackedSubset(t *testing.T) {
	all := bodies("a", "b", "c")
	sink := &reportNackedSink{nacked: [][][]byte{bodies("b", "c"), bodies("c")}}
	p := newTestPublisher(t, sink, clearProbe, 500, 5, time.Microsecond)
	if err := p.PublishBatch(context.Background(), all); err != nil {
		t.Fatalf("PublishBatch = %v; want nil after the queue drains", err)
	}
	want := [][][]byte{bodies("a", "b", "c"), bodies("b", "c"), bodies("c")}
	if !reflect.DeepEqual(sink.calls, want) {
		t.Fatalf("published bodies per call = %q; want %q (only the nacked subset re-sent each time)", sink.calls, want)
	}
}

func TestBackpressureMigratesShardOnNack(t *testing.T) {
	sink := &reportNackedSink{nacked: [][][]byte{bodies("a")}}
	p := newTestPublisher(t, sink, clearProbe, 500, 5, time.Microsecond)
	if err := p.PublishBatch(context.Background(), bodies("a")); err != nil {
		t.Fatalf("PublishBatch = %v; want nil", err)
	}
	want := []string{
		schedqueue.ShardQueue(schedqueue.ScheduledBase, 0),
		schedqueue.ShardQueue(schedqueue.ScheduledBase, 1),
	}
	if !reflect.DeepEqual(sink.shards, want) {
		t.Fatalf("published to shards %q; want %q (migrate-per-retry)", sink.shards, want)
	}
}

func TestBackpressuredFlag(t *testing.T) {
	sink := &reportNackedSink{nacked: [][][]byte{bodies("a")}}
	p := newTestPublisher(t, sink, clearProbe, 500, 5, time.Microsecond)
	if p.Backpressured() {
		t.Fatal("Backpressured = true before any publish; want false")
	}
	if err := p.PublishBatch(context.Background(), bodies("a")); err != nil {
		t.Fatalf("PublishBatch = %v; want nil", err)
	}
	if !p.Backpressured() {
		t.Fatal("Backpressured = false after a nacked wait; want true")
	}
	if p.Backpressured() {
		t.Fatal("Backpressured = true on the second read; want false (read-and-reset)")
	}
	sink2 := &reportNackedSink{}
	p2 := newTestPublisher(t, sink2, clearProbe, 500, 5, time.Microsecond)
	if err := p2.PublishBatch(context.Background(), bodies("x")); err != nil {
		t.Fatalf("PublishBatch = %v; want nil", err)
	}
	if p2.Backpressured() {
		t.Fatal("Backpressured = true after a wait-free publish; want false")
	}
}

func TestBackpressurePropagatesSinkError(t *testing.T) {
	boom := errors.New("broker connection reset")
	sink := &reportNackedSink{err: boom}
	p := newTestPublisher(t, sink, clearProbe, 500, 5, time.Microsecond)
	if err := p.PublishBatch(context.Background(), bodies("a")); !errors.Is(err, boom) {
		t.Fatalf("PublishBatch = %v; want the sink error propagated verbatim", err)
	}
	if len(sink.calls) != 1 {
		t.Fatalf("sink called %d times; want 1 (a real error must not be retried)", len(sink.calls))
	}
}

func TestBackpressureFirstTrySuccess(t *testing.T) {
	sink := &reportNackedSink{}
	p := newTestPublisher(t, sink, clearProbe, 500, 5, time.Microsecond)
	if err := p.PublishBatch(context.Background(), bodies("a")); err != nil {
		t.Fatalf("PublishBatch = %v; want nil", err)
	}
	if len(sink.calls) != 1 {
		t.Fatalf("sink called %d times; want 1", len(sink.calls))
	}
}

func TestBackpressureContextCancelUnwindsRetry(t *testing.T) {
	sink := &alwaysNackSink{}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	p := newTestPublisher(t, sink, clearProbe, 500, 5, time.Second)
	if err := p.PublishBatch(ctx, bodies("a")); !errors.Is(err, context.Canceled) {
		t.Fatalf("PublishBatch = %v; want context.Canceled", err)
	}
}

func TestBackpressureContextCancelUnwindsDamp(t *testing.T) {
	overProbe := func(string) (int, error) { return 1000, nil }
	sink := &reportNackedSink{}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	p := newTestPublisher(t, sink, overProbe, 500, 1_000_000, time.Second)
	if err := p.PublishBatch(ctx, bodies("a")); !errors.Is(err, context.Canceled) {
		t.Fatalf("PublishBatch = %v; want context.Canceled", err)
	}
	if len(sink.calls) != 0 {
		t.Fatalf("sink called %d times; want 0 (damped, never transmitted before cancel)", len(sink.calls))
	}
}

func TestBackpressureEscapeHatchTransmitsWhenAllShardsOver(t *testing.T) {
	overProbe := func(string) (int, error) { return 1000, nil }
	sink := &reportNackedSink{}
	p := newTestPublisher(t, sink, overProbe, 500, 3, time.Microsecond)
	if err := p.PublishBatch(context.Background(), bodies("a")); err != nil {
		t.Fatalf("PublishBatch = %v; want nil (escape hatch must transmit despite a jammed feed)", err)
	}
	if len(sink.calls) != 1 {
		t.Fatalf("sink called %d times; want 1 (one escape-hatch transmit)", len(sink.calls))
	}
	if !p.Backpressured() {
		t.Fatal("Backpressured = false; want true (it damped before escaping)")
	}
}

func TestBackpressureFailsOpenOnProbeError(t *testing.T) {
	probeErr := func(string) (int, error) { return 0, errors.New("queue depth probe failed") }
	sink := &reportNackedSink{}
	p := newTestPublisher(t, sink, probeErr, 500, 5, time.Microsecond)
	if err := p.PublishBatch(context.Background(), bodies("a")); err != nil {
		t.Fatalf("PublishBatch = %v; want nil (a probe error must fail open, not abort)", err)
	}
	if len(sink.calls) != 1 {
		t.Fatalf("sink called %d times; want 1 (published despite the probe error)", len(sink.calls))
	}
	if !p.DamperProbeFailed() {
		t.Fatal("DamperProbeFailed = false; want true (the fail-open must be observable)")
	}
	if p.DamperProbeFailed() {
		t.Fatal("DamperProbeFailed = true on the second read; want false (read-and-reset)")
	}
}

func TestBackpressureReserveIsShardLocal(t *testing.T) {
	probe := func(shard string) (int, error) {
		if shard == schedqueue.ShardQueue(schedqueue.ScheduledBase, 2) {
			return 0, nil
		}
		return 1000, nil
	}
	sink := &reportNackedSink{}
	p := newTestPublisher(t, sink, probe, 500, 5, time.Microsecond)
	if err := p.PublishBatch(context.Background(), bodies("a")); err != nil {
		t.Fatalf("PublishBatch = %v; want nil", err)
	}
	if len(sink.shards) != 1 || sink.shards[0] != schedqueue.ShardQueue(schedqueue.ScheduledBase, 2) {
		t.Fatalf("published to shards %q; want one publish to the only shard with room (%q)",
			sink.shards, schedqueue.ShardQueue(schedqueue.ScheduledBase, 2))
	}
	if p.Backpressured() {
		t.Fatal("Backpressured = true; want false (a sibling shard had room — no pacing)")
	}
}
