package main

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"producer"
)

func writeJSONL(t *testing.T, dir, name string, lines [][]byte) string {
	t.Helper()
	path := filepath.Join(dir, name)
	var buf bytes.Buffer
	for _, l := range lines {
		buf.Write(l)
		buf.WriteByte('\n')
	}
	if err := os.WriteFile(path, buf.Bytes(), 0o644); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestRunExtract_endToEnd(t *testing.T) {
	dir := t.TempDir()
	pub12, dig12, sig12 := ecdsaFixture(t, "P-256")
	pub13, dig13, sig13 := ecdsaFixture(t, "P-384")
	pubBad, digBad, _ := ecdsaFixture(t, "P-256")
	_, _, sigOther := ecdsaFixture(t, "P-256")

	lines := [][]byte{
		buildHandshakeLine(t, hsParams{keyAlgo: "ECDSA", curve: "P-256", pubB64: pub12, digestB64: dig12, sigB64: sig12}),
		buildHandshakeLine(t, hsParams{keyAlgo: "RSA"}),
		[]byte(`{ this is not json`),
		buildHandshakeLine(t, hsParams{keyAlgo: "ECDSA", curve: "P-256", pubB64: pubBad, digestB64: digBad, sigB64: sigOther}),
		buildHandshakeLine(t, hsParams{tls13: true, keyAlgo: "ECDSA", curve: "P-384", pubB64: pub13, digestB64: dig13, sigB64: sig13}),
	}
	input := writeJSONL(t, dir, "scan.jsonl", lines)
	stateDir := filepath.Join(dir, "state")

	sink := &producer.RecordingSubmitSink{}
	var logw bytes.Buffer
	stats, err := runExtract(context.Background(), extractConfig{
		files:    []string{input},
		stateDir: stateDir,
		maxSigs:  1000,
		sink:     sink,
		logw:     &logw,
	})
	if err != nil {
		t.Fatalf("runExtract: %v", err)
	}

	if stats.signatures != 2 {
		t.Errorf("signatures = %d, want 2", stats.signatures)
	}
	if stats.bundles != 2 {
		t.Errorf("bundles = %d, want 2 (two distinct keys)", stats.bundles)
	}
	if stats.skipped != 1 {
		t.Errorf("skipped = %d, want 1 (the RSA line)", stats.skipped)
	}
	if stats.parseErrors != 1 {
		t.Errorf("parseErrors = %d, want 1 (the bad-JSON line)", stats.parseErrors)
	}
	if stats.dropped != 1 {
		t.Errorf("dropped = %d, want 1 (the verify-failure line)", stats.dropped)
	}
	if len(sink.Bundles()) != 2 {
		t.Fatalf("sink received %d bundles, want 2", len(sink.Bundles()))
	}
	if !strings.Contains(logw.String(), "dropped:") {
		t.Errorf("expected a 'dropped:' log line for the verify failure; got %q", logw.String())
	}
	for _, b := range sink.Bundles() {
		for _, s := range b.Signatures {
			if len(s.MsgHash) != len(s.R) || len(s.R) != len(s.S) {
				t.Errorf("ragged widths in bundle: %d/%d/%d", len(s.MsgHash), len(s.R), len(s.S))
			}
		}
	}
	if !strings.Contains(logw.String(), "scan.jsonl") {
		t.Errorf("expected the drop log to name the file; got %q", logw.String())
	}

	sink2 := &producer.RecordingSubmitSink{}
	stats2, err := runExtract(context.Background(), extractConfig{
		files:    []string{input},
		stateDir: stateDir,
		maxSigs:  1000,
		sink:     sink2,
		logw:     &bytes.Buffer{},
	})
	if err != nil {
		t.Fatalf("runExtract (resume): %v", err)
	}
	if stats2.filesSkipped != 1 || stats2.bundles != 0 {
		t.Errorf("resume should skip the completed file: filesSkipped=%d bundles=%d", stats2.filesSkipped, stats2.bundles)
	}
}

func TestRunExtract_haltsOnMissingFile(t *testing.T) {
	_, err := runExtract(context.Background(), extractConfig{
		files:   []string{"/no/such/file.jsonl"},
		maxSigs: 10,
		sink:    &producer.RecordingSubmitSink{},
		logw:    &bytes.Buffer{},
	})
	if err == nil {
		t.Fatal("expected runExtract to halt on a missing input file")
	}
}

func TestRunExtract_haltsOnSinkError(t *testing.T) {
	dir := t.TempDir()
	pub, dig, sig := ecdsaFixture(t, "P-256")
	input := writeJSONL(t, dir, "s.jsonl", [][]byte{
		buildHandshakeLine(t, hsParams{keyAlgo: "ECDSA", curve: "P-256", pubB64: pub, digestB64: dig, sigB64: sig}),
	})
	sink := &producer.RecordingSubmitSink{}
	sink.SetSubmitErr(context.DeadlineExceeded)
	if _, err := runExtract(context.Background(), extractConfig{
		files:   []string{input},
		maxSigs: 1,
		sink:    sink,
		logw:    &bytes.Buffer{},
	}); err == nil {
		t.Fatal("expected runExtract to halt when the sink fails")
	}
}
