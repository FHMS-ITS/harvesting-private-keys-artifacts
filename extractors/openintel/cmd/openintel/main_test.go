package main

import (
	"io"
	"os"
	"testing"
)

func parse(args ...string) (runOptions, error) {
	return parseRunFlags(args, io.Discard)
}

func TestParseRunFlags_Valid(t *testing.T) {
	dir := t.TempDir()
	opts, err := parse(
		"--data-dir", dir,
		"--api-addr", "controller:50051",
	)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if opts.dataDir != dir {
		t.Errorf("dataDir = %q, want %q", opts.dataDir, dir)
	}
	if opts.apiAddr != "controller:50051" {
		t.Errorf("apiAddr = %q", opts.apiAddr)
	}
	if opts.stateDir == "" {
		t.Error("state dir default empty")
	}
	if opts.parallelism != 1 {
		t.Errorf("parallelism default = %d, want 1", opts.parallelism)
	}
}

func TestParseRunFlags_Parallelism(t *testing.T) {
	dir := t.TempDir()
	for _, flag := range []string{"--parallelism", "-j", "--j"} {
		opts, err := parse("--data-dir", dir, "--dry-run", flag, "8")
		if err != nil {
			t.Fatalf("parse %s: %v", flag, err)
		}
		if opts.parallelism != 8 {
			t.Errorf("%s 8: parallelism = %d, want 8", flag, opts.parallelism)
		}
	}
	if _, err := parse("--data-dir", dir, "--dry-run", "-j", "0"); err == nil {
		t.Error("-j 0: expected error, got nil")
	}
}

func TestParseRunFlags_RequiredMissing(t *testing.T) {
	dir := t.TempDir()
	if _, err := parse("--data-dir", dir, "--api-addr", "c:1"); err != nil {
		t.Fatalf("baseline should parse: %v", err)
	}
	if _, err := parse("--api-addr", "c:1"); err == nil {
		t.Error("missing --data-dir: expected error, got nil")
	}
}

func TestParseRunFlags_BadValues(t *testing.T) {
	cases := map[string][]string{
		"data-dir missing on disk": {"--data-dir", "/no/such/dir", "--api-addr", "c:1"},
		"empty state-dir":          {"--data-dir", t.TempDir(), "--api-addr", "c:1", "--state-dir", ""},
	}
	for name, args := range cases {
		if _, err := parse(args...); err == nil {
			t.Errorf("%s: expected error, got nil", name)
		}
	}
}

func TestParseRunFlags_DataDirMustBeDir(t *testing.T) {
	f, err := os.CreateTemp(t.TempDir(), "notadir")
	if err != nil {
		t.Fatal(err)
	}
	f.Close()
	if _, err := parse("--data-dir", f.Name(), "--api-addr", "c:1"); err == nil {
		t.Error("--data-dir pointing at a file: expected error, got nil")
	}
}

func TestParseRunFlags_MaxBundlesPerSec(t *testing.T) {
	dir := t.TempDir()
	live := func(extra ...string) []string {
		return append([]string{"--data-dir", dir, "--api-addr", "c:1"}, extra...)
	}
	opts, err := parse(live()...)
	if err != nil {
		t.Fatalf("baseline: %v", err)
	}
	if opts.maxBundlesPerSec != 0 {
		t.Errorf("unset --max-bundles-per-sec = %v, want 0 (off)", opts.maxBundlesPerSec)
	}
	opts, err = parse(live("--max-bundles-per-sec", "5000")...)
	if err != nil {
		t.Fatalf("valid: %v", err)
	}
	if opts.maxBundlesPerSec != 5000 {
		t.Errorf("--max-bundles-per-sec 5000 = %v, want 5000", opts.maxBundlesPerSec)
	}
	for _, bad := range []string{"0", "-1", "abc"} {
		if _, err := parse(live("--max-bundles-per-sec", bad)...); err == nil {
			t.Errorf("--max-bundles-per-sec %s: expected error, got nil", bad)
		}
	}
	if _, err := parse("--data-dir", dir, "--dry-run", "--max-bundles-per-sec", "5000"); err == nil {
		t.Error("--dry-run + --max-bundles-per-sec: expected error, got nil")
	}
}

func TestParseRunFlags_MetricsAddr(t *testing.T) {
	dir := t.TempDir()
	live := func(extra ...string) []string {
		return append([]string{"--data-dir", dir, "--api-addr", "c:1"}, extra...)
	}
	opts, err := parse(live("--metrics-addr", "0.0.0.0:9100")...)
	if err != nil {
		t.Fatalf("valid: %v", err)
	}
	if opts.metricsAddr != "0.0.0.0:9100" {
		t.Errorf("metricsAddr = %q, want 0.0.0.0:9100", opts.metricsAddr)
	}
	opts, err = parse(live()...)
	if err != nil {
		t.Fatalf("baseline: %v", err)
	}
	if opts.metricsAddr != "" {
		t.Errorf("default metricsAddr = %q, want empty (off)", opts.metricsAddr)
	}
	if _, err := parse("--data-dir", dir, "--dry-run", "--metrics-addr", "0.0.0.0:9100"); err == nil {
		t.Error("--dry-run + --metrics-addr: expected error, got nil")
	}
}

func TestParseRunFlags_Algos(t *testing.T) {
	dir := t.TempDir()
	live := func(extra ...string) []string {
		return append([]string{"--data-dir", dir, "--api-addr", "c:1"}, extra...)
	}

	opts, err := parse(live()...)
	if err != nil {
		t.Fatalf("default: %v", err)
	}
	for _, alg := range []int32{13, 14, 15, 16} {
		if !opts.algos[alg] {
			t.Errorf("default --algos should include algorithm %d", alg)
		}
	}

	opts, err = parse(live("--algos", "eddsa")...)
	if err != nil {
		t.Fatalf("eddsa: %v", err)
	}
	if opts.algos[13] || opts.algos[14] {
		t.Error("--algos eddsa must exclude ECDSA (13/14)")
	}
	if !opts.algos[15] || !opts.algos[16] {
		t.Error("--algos eddsa must include 15/16")
	}

	opts, err = parse(live("--algos", "ecdsa")...)
	if err != nil {
		t.Fatalf("ecdsa: %v", err)
	}
	if !opts.algos[13] || !opts.algos[14] {
		t.Error("--algos ecdsa must include 13/14")
	}
	if opts.algos[15] || opts.algos[16] {
		t.Error("--algos ecdsa must exclude EdDSA (15/16)")
	}

	if _, err := parse(live("--algos", "rsa")...); err == nil {
		t.Error("--algos rsa: expected error for unknown family, got nil")
	}
	if _, err := parse(live("--algos", "")...); err == nil {
		t.Error("--algos '': expected error, got nil")
	}
}

func TestParseRunFlags_ApiAddrConditional(t *testing.T) {
	dir := t.TempDir()
	noAPI := []string{"--data-dir", dir}

	if _, err := parse(noAPI...); err == nil {
		t.Error("missing --api-addr without --dry-run should error")
	}
	opts, err := parse("--data-dir", dir, "--dry-run")
	if err != nil {
		t.Fatalf("--dry-run without --api-addr should parse: %v", err)
	}
	if !opts.dryRun || opts.apiAddr != "" {
		t.Errorf("dryRun=%v apiAddr=%q", opts.dryRun, opts.apiAddr)
	}
}
