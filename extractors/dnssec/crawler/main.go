package main

import (
	"context"
	"fmt"
	"os"
	"os/signal"
	"syscall"
)

const usage = `dnssec_crawler {scan,crawl} [flags]

Subcommands:
  scan   DNSKEY survey (one DNSKEY query per domain, JSONL output)
  crawl  Full signature collection, streams Bundles to bn api via gRPC

Run 'dnssec_crawler <subcommand> -h' for flags.
`

func main() {
	if len(os.Args) < 2 {
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	var err error
	switch os.Args[1] {
	case "scan":
		err = runScan(ctx, os.Args[2:], os.Stdout, os.Stderr)
	case "crawl":
		err = runCrawl(ctx, os.Args[2:], os.Stderr)
	case "-h", "--help", "help":
		fmt.Fprint(os.Stdout, usage)
		return
	default:
		fmt.Fprintf(os.Stderr, "unknown subcommand %q\n\n%s", os.Args[1], usage)
		os.Exit(2)
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "dnssec_crawler: %v\n", err)
		os.Exit(1)
	}
}
