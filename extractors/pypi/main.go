package main

import (
	"context"
	"flag"
	"fmt"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	bnv1 "bn/schemas/gen/go/biased_nonces/v1"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	if err := run(ctx, os.Args[1:], os.Stderr); err != nil {
		fmt.Fprintf(os.Stderr, "pypi_extractor: %v\n", err)
		os.Exit(1)
	}
}

func run(ctx context.Context, args []string, logw *os.File) error {
	fs := flag.NewFlagSet("pypi_extractor", flag.ContinueOnError)
	indexURL := fs.String("index-url", "https://pypi.org", "PyPI Simple index base URL")
	apiAddr := fs.String("api-addr", "", "bn api gRPC endpoint host:port (required)")
	stateDir := fs.String("state-dir", "", "checkpoint directory for resume (optional)")
	rateLimit := fs.Duration("rate-limit", 100*time.Millisecond, "minimum delay between HTTP requests")
	httpTimeout := fs.Duration("http-timeout", 30*time.Second, "per-request HTTP timeout")
	maxSigs := fs.Int("max-sigs", 10000, "flush a pubkey's Bundle once it reaches this many signatures")
	submitDeadline := fs.Duration("submit-deadline", 30*time.Second, "per-SubmitBatch call deadline")
	maxRetries := fs.Int("max-retries", 5, "consecutive transient SubmitBatch failures tolerated before halting")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *apiAddr == "" {
		return fmt.Errorf("--api-addr is required")
	}
	if *indexURL == "" {
		return fmt.Errorf("--index-url is required")
	}
	if *maxSigs <= 0 {
		return fmt.Errorf("--max-sigs must be > 0, got %d", *maxSigs)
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

	stats, err := runCrawl(ctx, crawlConfig{
		indexURL:   *indexURL,
		httpClient: &http.Client{Timeout: *httpTimeout},
		rateLimit:  *rateLimit,
		stateDir:   *stateDir,
		maxSigs:    *maxSigs,
		sink:       sink,
		logw:       logw,
	})
	fmt.Fprintf(logw, "pypi_extractor: projects=%d files-with-provenance=%d attestations=%d bundles=%d signatures=%d (non-ecdsa=%d dropped=%d)\n",
		stats.projects, stats.filesWithProvenance, stats.attestations, stats.bundles, stats.signatures,
		stats.skippedNonECDSA, stats.dropped)
	if err != nil {
		return err
	}
	return nil
}
