package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"sort"
	"syscall"
	"time"

	bnv1 "bn/schemas/gen/go/biased_nonces/v1"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
)

type globList []string

func (g *globList) String() string { return fmt.Sprint([]string(*g)) }
func (g *globList) Set(v string) error {
	*g = append(*g, v)
	return nil
}

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	if err := run(ctx, os.Args[1:], os.Stderr); err != nil {
		fmt.Fprintf(os.Stderr, "tls_extractor: %v\n", err)
		os.Exit(1)
	}
}

func run(ctx context.Context, args []string, logw *os.File) error {
	fs := flag.NewFlagSet("tls_extractor", flag.ContinueOnError)
	var inputs globList
	fs.Var(&inputs, "input", "input JSONL glob pattern (repeatable; required)")
	apiAddr := fs.String("api-addr", "", "bn api gRPC endpoint host:port (required)")
	stateDir := fs.String("state-dir", "", "checkpoint directory for resume (optional)")
	maxSigs := fs.Int("max-sigs", 10000, "flush a pubkey's Bundle once it reaches this many signatures")
	submitDeadline := fs.Duration("submit-deadline", 30*time.Second, "per-SubmitBatch call deadline")
	maxRetries := fs.Int("max-retries", 5, "consecutive transient SubmitBatch failures tolerated before halting")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if len(inputs) == 0 {
		return fmt.Errorf("--input is required")
	}
	if *apiAddr == "" {
		return fmt.Errorf("--api-addr is required")
	}
	if *maxSigs <= 0 {
		return fmt.Errorf("--max-sigs must be > 0, got %d", *maxSigs)
	}

	files, err := expandGlobs(inputs)
	if err != nil {
		return err
	}
	if len(files) == 0 {
		return fmt.Errorf("no files matched %v", []string(inputs))
	}

	conn, err := grpc.NewClient(*apiAddr, grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		return fmt.Errorf("dial %s: %w", *apiAddr, err)
	}
	defer func() { _ = conn.Close() }()

	sink, err := NewGrpcBatchSink(bnv1.NewIngestServiceClient(conn), *submitDeadline, *maxRetries)
	if err != nil {
		return err
	}

	stats, err := runExtract(ctx, extractConfig{
		files:    files,
		stateDir: *stateDir,
		maxSigs:  *maxSigs,
		sink:     sink,
		logw:     logw,
	})
	fmt.Fprintf(logw, "tls_extractor: files=%d skipped=%d lines=%d bundles=%d signatures=%d (no-sig=%d parse-errors=%d dropped=%d)\n",
		stats.filesProcessed, stats.filesSkipped, stats.linesRead, stats.bundles, stats.signatures,
		stats.skipped, stats.parseErrors, stats.dropped)
	if err != nil {
		return err
	}
	return nil
}

func expandGlobs(patterns []string) ([]string, error) {
	seen := map[string]bool{}
	var out []string
	for _, p := range patterns {
		matches, err := filepath.Glob(p)
		if err != nil {
			return nil, fmt.Errorf("glob %q: %w", p, err)
		}
		for _, m := range matches {
			if !seen[m] {
				seen[m] = true
				out = append(out, m)
			}
		}
	}
	sort.Strings(out)
	return out, nil
}
