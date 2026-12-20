package backfill

import (
	"bytes"
	"log/slog"
	"strings"
	"testing"
)

func progressLines(out string) int {
	return strings.Count(out, `msg="backfill progress"`)
}

func TestProgressTrackerReportsOnPercentIncrease(t *testing.T) {
	var buf bytes.Buffer
	log := slog.New(slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: slog.LevelInfo}))
	p := newProgressTracker(1000, log)

	p.report(0, 0)
	p.report(5, 0)
	p.report(10, 1)
	p.report(15, 1)
	p.report(250, 5)

	if got := progressLines(buf.String()); got != 3 {
		t.Fatalf("progress lines = %d, want 3\n%s", got, buf.String())
	}
	if !strings.Contains(buf.String(), "percent=25") {
		t.Errorf("missing percent=25 in:\n%s", buf.String())
	}
	if !strings.Contains(buf.String(), "processed=5") {
		t.Errorf("missing processed=5 in:\n%s", buf.String())
	}
}

func TestProgressTrackerZeroTotalSilent(t *testing.T) {
	var buf bytes.Buffer
	log := slog.New(slog.NewTextHandler(&buf, nil))
	p := newProgressTracker(0, log)

	p.report(100, 1)

	if buf.Len() != 0 {
		t.Errorf("expected no output for zero total, got: %s", buf.String())
	}
}

func TestCountingReader(t *testing.T) {
	cr := &countingReader{r: strings.NewReader("hello world")}
	got, err := cr.Read(make([]byte, 5))
	if err != nil {
		t.Fatalf("Read: %v", err)
	}
	if got != 5 || cr.n != 5 {
		t.Fatalf("after first read: got=%d n=%d, want 5/5", got, cr.n)
	}
	if _, err := cr.Read(make([]byte, 100)); err != nil {
		t.Fatalf("Read: %v", err)
	}
	if cr.n != 11 {
		t.Fatalf("n = %d, want 11", cr.n)
	}
}
