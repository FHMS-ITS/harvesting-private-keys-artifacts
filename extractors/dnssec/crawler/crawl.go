package main

import (
	"bufio"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"math/rand"
	"os"
	"runtime/debug"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	bnv1 "bn/schemas/gen/go/biased_nonces/v1"

	"github.com/zmap/dns"
	"github.com/zmap/zdns/v2/src/zdns"
	"golang.org/x/sync/errgroup"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
)

type crawlOptions struct {
	Input               string
	StateDir            string
	APIAddr             string
	Concurrency         int
	BundleMaxSigs       int
	BundleIdle          time.Duration
	GrpcSubmitTimeout   time.Duration
	ReconnectMaxRetries int
	CheckpointEvery     int
	SigSinkBuffer       int
	NumSubdomains       int
	SubdomainLenMin     int
	SubdomainLenMax     int
}

func defaultCrawlOptions() crawlOptions {
	return crawlOptions{
		Concurrency:         1000,
		BundleMaxSigs:       128,
		BundleIdle:          5 * time.Second,
		GrpcSubmitTimeout:   60 * time.Second,
		ReconnectMaxRetries: 10,
		CheckpointEvery:     1000,
		SigSinkBuffer:       4096,
		NumSubdomains:       10,
		SubdomainLenMin:     8,
		SubdomainLenMax:     12,
	}
}

func parseCrawlFlags(args []string, logOut io.Writer) (crawlOptions, error) {
	opts := defaultCrawlOptions()
	fs := flag.NewFlagSet("crawl", flag.ContinueOnError)
	fs.SetOutput(logOut)
	fs.StringVar(&opts.Input, "input", "", "input chunk file, one domain per line (required)")
	fs.StringVar(&opts.StateDir, "state-dir", "", "directory holding progress.json (required)")
	fs.StringVar(&opts.APIAddr, "api-addr", "", "bn api gRPC endpoint host:port (required)")
	fs.IntVar(&opts.Concurrency, "concurrency", opts.Concurrency, "max in-flight DNS goroutines")
	fs.IntVar(&opts.BundleMaxSigs, "bundle-max-sigs", opts.BundleMaxSigs, "per-pubkey buffer size flush threshold")
	fs.DurationVar(&opts.BundleIdle, "bundle-idle", opts.BundleIdle, "per-pubkey buffer idle flush threshold")
	fs.DurationVar(&opts.GrpcSubmitTimeout, "grpc-submit-timeout", opts.GrpcSubmitTimeout, "per-RPC submit deadline")
	fs.IntVar(&opts.ReconnectMaxRetries, "reconnect-max-retries", opts.ReconnectMaxRetries, "max consecutive transient SubmitStream failures before halting")
	fs.IntVar(&opts.CheckpointEvery, "checkpoint-every", opts.CheckpointEvery, "progress.json rewrite cadence (domains)")
	fs.IntVar(&opts.SigSinkBuffer, "sigsink-buffer", opts.SigSinkBuffer, "capacity of the validator->submitter channel")
	if err := fs.Parse(args); err != nil {
		return crawlOptions{}, err
	}
	if opts.Input == "" {
		return crawlOptions{}, errors.New("crawl: --input is required")
	}
	if opts.StateDir == "" {
		return crawlOptions{}, errors.New("crawl: --state-dir is required")
	}
	if opts.APIAddr == "" {
		return crawlOptions{}, errors.New("crawl: --api-addr is required")
	}
	if opts.Concurrency <= 0 || opts.BundleMaxSigs <= 0 || opts.BundleIdle <= 0 ||
		opts.GrpcSubmitTimeout <= 0 || opts.CheckpointEvery <= 0 || opts.SigSinkBuffer <= 0 {
		return crawlOptions{}, fmt.Errorf("crawl: positive integers required for all sizing flags: %+v", opts)
	}
	if opts.ReconnectMaxRetries < 0 {
		return crawlOptions{}, fmt.Errorf("crawl: --reconnect-max-retries must be >= 0, got %d", opts.ReconnectMaxRetries)
	}
	return opts, nil
}

func crawlDomain(ctx context.Context, rc *zdns.ResolverConfig, domain string, opts crawlOptions, rng *rand.Rand) error {
	if domain = strings.TrimSpace(domain); domain == "" {
		return errors.New("crawlDomain: empty domain")
	}
	resolver, err := zdns.InitResolver(rc)
	if err != nil {
		return fmt.Errorf("crawlDomain %q: init resolver: %w", domain, err)
	}
	defer resolver.Close()

	qDNSKEY := &zdns.Question{Name: domain, Type: dns.TypeDNSKEY, Class: dns.ClassINET}
	res, _, _, err := resolver.IterativeLookup(ctx, qDNSKEY)
	if err != nil {
		return fmt.Errorf("crawlDomain %q: DNSKEY: %w", domain, err)
	}

	hasTarget := false
	for _, rr := range res.Answers {
		key, ok := rr.(zdns.DNSKEYAnswer)
		if !ok {
			continue
		}
		switch key.Algorithm {
		case dns.ECDSAP256SHA256, dns.ECDSAP384SHA384, dns.ED25519, dns.ED448:
			hasTarget = true
		}
		if hasTarget {
			break
		}
	}
	if !hasTarget {
		return nil
	}

	qA := &zdns.Question{Name: domain, Type: dns.TypeA, Class: dns.ClassINET}
	if _, _, _, err := resolver.IterativeLookup(ctx, qA); err != nil {
		return fmt.Errorf("crawlDomain %q: A %q: %w", domain, domain, err)
	}

	for i := 0; i < opts.NumSubdomains; i++ {
		labLen := opts.SubdomainLenMin + rng.Intn(opts.SubdomainLenMax-opts.SubdomainLenMin+1)
		sub := randomLabel(rng, labLen) + "." + domain
		qSub := &zdns.Question{Name: sub, Type: dns.TypeA, Class: dns.ClassINET}
		if _, _, _, err := resolver.IterativeLookup(ctx, qSub); err != nil {
			return fmt.Errorf("crawlDomain %q: A %q: %w", domain, sub, err)
		}
	}
	return nil
}

func randomLabel(rng *rand.Rand, n int) string {
	const letters = "abcdefghijklmnopqrstuvwxyz0123456789"
	b := make([]byte, n)
	for i := range b {
		b[i] = letters[rng.Intn(len(letters))]
	}
	return string(b)
}

func runCrawl(ctx context.Context, args []string, logOut io.Writer) error {
	opts, err := parseCrawlFlags(args, logOut)
	if err != nil {
		return err
	}

	in, err := os.Open(opts.Input)
	if err != nil {
		return fmt.Errorf("crawl: open input: %w", err)
	}
	defer in.Close()
	inputHash, err := ComputeInputHash(in)
	if err != nil {
		return fmt.Errorf("crawl: hash input: %w", err)
	}
	if _, err := in.Seek(0, io.SeekStart); err != nil {
		return fmt.Errorf("crawl: rewind input: %w", err)
	}

	startLine, err := ResumeOrStart(opts.StateDir, inputHash)
	if err != nil {
		return fmt.Errorf("crawl: %w", err)
	}
	fmt.Fprintf(logOut, "crawl: input_hash=%s start_line=%d\n", inputHash, startLine)

	conn, err := grpc.NewClient(opts.APIAddr,
		grpc.WithTransportCredentials(insecure.NewCredentials()),
	)
	if err != nil {
		return fmt.Errorf("crawl: dial %s: %w", opts.APIAddr, err)
	}
	defer conn.Close()
	client := bnv1.NewIngestServiceClient(conn)

	sink, err := NewGrpcSubmitSink(ctx, client, opts.GrpcSubmitTimeout, opts.ReconnectMaxRetries)
	if err != nil {
		return fmt.Errorf("crawl: open SubmitStream: %w", err)
	}

	buf := NewPubkeyBuffer(opts.BundleMaxSigs, opts.BundleIdle, func(b *bnv1.Bundle) error {
		return sink.Submit(ctx, b)
	})

	sigCh := make(chan dns.SigResult, opts.SigSinkBuffer)
	dns.SigSink = sigCh

	var submitterErr atomic.Pointer[error]
	submitterDone := make(chan struct{})
	var bufMu sync.Mutex
	go func() {
		defer close(submitterDone)
		for sr := range sigCh {
			entry, err := ConvertSigResult(sr)
			if err != nil {
				fmt.Fprintf(logOut, "crawl: convert: %v\n", err)
				continue
			}
			bufMu.Lock()
			if err := buf.Add(time.Now(), entry); err != nil {
				bufMu.Unlock()
				e := fmt.Errorf("crawl: buffer Add: %w", err)
				submitterErr.Store(&e)
				return
			}
			bufMu.Unlock()
		}
		bufMu.Lock()
		defer bufMu.Unlock()
		if err := buf.FlushAll(); err != nil {
			e := fmt.Errorf("crawl: final FlushAll: %w", err)
			submitterErr.Store(&e)
		}
	}()

	tickerCtx, cancelTicker := context.WithCancel(ctx)
	go func() {
		t := time.NewTicker(time.Second)
		defer t.Stop()
		for {
			select {
			case <-tickerCtx.Done():
				return
			case now := <-t.C:
				bufMu.Lock()
				if err := buf.FlushIdle(now); err != nil {
					fmt.Fprintf(logOut, "crawl: FlushIdle: %v\n", err)
				}
				bufMu.Unlock()
			}
		}
	}()

	rc := zdns.NewResolverConfig()
	rc.DNSSecEnabled = true
	rc.ShouldValidateDNSSEC = true

	g, ectx := errgroup.WithContext(ctx)
	g.SetLimit(opts.Concurrency)

	scanner := bufio.NewScanner(in)
	scanner.Buffer(make([]byte, 1<<20), 1<<20)

	var processed atomic.Int64
	lineIdx := 0
	advancedSinceCheckpoint := 0

	rng := rand.New(rand.NewSource(time.Now().UnixNano())) //nolint:gosec
	var rngMu sync.Mutex

	for scanner.Scan() {
		idx := lineIdx
		lineIdx++
		if idx < startLine {
			continue
		}
		domain := strings.TrimSpace(scanner.Text())
		if domain == "" {
			continue
		}

		g.Go(func() error {
			rngMu.Lock()
			localRng := rand.New(rand.NewSource(rng.Int63())) //nolint:gosec
			rngMu.Unlock()
			if err := safeCrawl(ectx, rc, domain, opts, localRng); err != nil {
				fmt.Fprintf(logOut, "crawl: %v\n", err)
			}
			processed.Add(1)
			return nil
		})

		advancedSinceCheckpoint++
		if advancedSinceCheckpoint >= opts.CheckpointEvery {
			if err := WriteProgress(opts.StateDir, Progress{
				Version:   1,
				InputHash: inputHash,
				NextLine:  lineIdx,
				UpdatedAt: time.Now().UnixNano(),
			}); err != nil {
				cancelTicker()
				close(sigCh)
				dns.SigSink = nil
				<-submitterDone
				_ = sink.Close()
				return fmt.Errorf("crawl: checkpoint: %w", err)
			}
			advancedSinceCheckpoint = 0
		}
	}
	if err := scanner.Err(); err != nil {
		cancelTicker()
		close(sigCh)
		dns.SigSink = nil
		<-submitterDone
		_ = sink.Close()
		return fmt.Errorf("crawl: read input: %w", err)
	}

	gErr := g.Wait()

	cancelTicker()
	close(sigCh)
	dns.SigSink = nil
	<-submitterDone

	closeErr := sink.Close()

	finalErr := WriteProgress(opts.StateDir, Progress{
		Version:   1,
		InputHash: inputHash,
		NextLine:  lineIdx,
		UpdatedAt: time.Now().UnixNano(),
	})

	if subErr := submitterErr.Load(); subErr != nil {
		return *subErr
	}
	if gErr != nil {
		return fmt.Errorf("crawl: errgroup: %w", gErr)
	}
	if closeErr != nil {
		return closeErr
	}
	if finalErr != nil {
		return fmt.Errorf("crawl: final checkpoint: %w", finalErr)
	}
	fmt.Fprintf(logOut, "crawl: done, processed=%d\n", processed.Load())
	return nil
}

func safeCrawl(ctx context.Context, rc *zdns.ResolverConfig, domain string, opts crawlOptions, rng *rand.Rand) (err error) {
	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("safeCrawl %q: panic: %v\n%s", domain, r, debug.Stack())
		}
	}()
	return crawlDomain(ctx, rc, domain, opts, rng)
}
