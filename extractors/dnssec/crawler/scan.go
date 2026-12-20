package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"runtime/debug"
	"slices"
	"strings"
	"time"

	"github.com/zmap/dns"
	"github.com/zmap/zdns/v2/src/zdns"
	"golang.org/x/sync/errgroup"
)

type DomainScan struct {
	Domain         string   `json:"domain"`
	KeyTypes       []string `json:"key_types"`
	RequestsMade   int      `json:"requests_made"`
	CachedRequests int      `json:"cached_requests"`
	ScanDate       int64    `json:"scan_date"`
}

func formatScanLine(s DomainScan) (string, error) {
	b, err := json.Marshal(s)
	if err != nil {
		return "", fmt.Errorf("formatScanLine: %w", err)
	}
	return string(b), nil
}

func scanDomain(ctx context.Context, rc *zdns.ResolverConfig, domain string) (*DomainScan, error) {
	if domain = strings.TrimSpace(domain); domain == "" {
		return nil, errors.New("scanDomain: empty domain")
	}
	resolver, err := zdns.InitResolver(rc)
	if err != nil {
		return nil, fmt.Errorf("scanDomain: init resolver: %w", err)
	}
	defer resolver.Close()

	qDNSKEY := &zdns.Question{Name: domain, Type: dns.TypeDNSKEY, Class: dns.ClassINET}
	res, trace, _, err := resolver.IterativeLookup(ctx, qDNSKEY)
	if err != nil {
		return nil, fmt.Errorf("scanDomain %q: %w", domain, err)
	}

	out := &DomainScan{
		Domain:   domain,
		KeyTypes: []string{},
		ScanDate: time.Now().Unix(),
	}
	for _, step := range trace {
		out.RequestsMade++
		if step.Cached {
			out.CachedRequests++
		}
	}
	for _, rr := range res.Answers {
		key, ok := rr.(zdns.DNSKEYAnswer)
		if !ok {
			continue
		}
		algStr, known := dns.AlgorithmToString[key.Algorithm]
		if !known {
			algStr = fmt.Sprintf("UNKNOWN(alg=%d)", key.Algorithm)
		}
		if !slices.Contains(out.KeyTypes, algStr) {
			out.KeyTypes = append(out.KeyTypes, algStr)
		}
	}
	return out, nil
}

func runScan(ctx context.Context, args []string, stdout, logOut io.Writer) error {
	fs := flag.NewFlagSet("scan", flag.ContinueOnError)
	fs.SetOutput(logOut)
	input := fs.String("input", "", "input chunk file, one domain per line (required)")
	output := fs.String("output", "", "JSONL output path (default stdout)")
	concurrency := fs.Int("concurrency", 1000, "max in-flight DNS goroutines")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *input == "" {
		return errors.New("scan: --input is required")
	}

	in, err := os.Open(*input)
	if err != nil {
		return fmt.Errorf("scan: open %s: %w", *input, err)
	}
	defer in.Close()

	out := stdout
	if *output != "" {
		f, err := os.Create(*output)
		if err != nil {
			return fmt.Errorf("scan: create %s: %w", *output, err)
		}
		defer f.Close()
		out = f
	}

	rc := zdns.NewResolverConfig()
	rc.DNSSecEnabled = true

	g, ectx := errgroup.WithContext(ctx)
	g.SetLimit(*concurrency)

	writeCh := make(chan string, 1024)
	writeDone := make(chan struct{})
	go func() {
		defer close(writeDone)
		bw := bufio.NewWriter(out)
		for line := range writeCh {
			if _, err := bw.WriteString(line); err != nil {
				fmt.Fprintf(logOut, "scan: write line: %v\n", err)
				return
			}
			if _, err := bw.WriteString("\n"); err != nil {
				fmt.Fprintf(logOut, "scan: write newline: %v\n", err)
				return
			}
		}
		if err := bw.Flush(); err != nil {
			fmt.Fprintf(logOut, "scan: flush: %v\n", err)
		}
	}()

	scanner := bufio.NewScanner(in)
	scanner.Buffer(make([]byte, 1<<20), 1<<20)
	for scanner.Scan() {
		domain := strings.TrimSpace(scanner.Text())
		if domain == "" {
			continue
		}
		g.Go(func() error {
			res, err := safeScan(ectx, rc, domain)
			if err != nil {
				fmt.Fprintf(logOut, "scan: %v\n", err)
				return nil
			}
			line, err := formatScanLine(*res)
			if err != nil {
				fmt.Fprintf(logOut, "scan: format %s: %v\n", domain, err)
				return nil
			}
			select {
			case writeCh <- line:
			case <-ectx.Done():
				return ectx.Err()
			}
			return nil
		})
	}
	if err := scanner.Err(); err != nil {
		close(writeCh)
		<-writeDone
		return fmt.Errorf("scan: read input: %w", err)
	}
	if err := g.Wait(); err != nil {
		close(writeCh)
		<-writeDone
		return fmt.Errorf("scan: errgroup: %w", err)
	}
	close(writeCh)
	<-writeDone
	return nil
}

func safeScan(ctx context.Context, rc *zdns.ResolverConfig, domain string) (res *DomainScan, err error) {
	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("safeScan %q: panic: %v\n%s", domain, r, debug.Stack())
		}
	}()
	return scanDomain(ctx, rc, domain)
}
