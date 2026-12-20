package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	bnv1 "bn/schemas/gen/go/biased_nonces/v1"
	openintel "openintel_extractor"
	"openintel_extractor/pace"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
)

const usage = `openintel run [flags]

Reads a local directory of mirrored OpenINTEL fdns Parquet, verifies ECC DNSSEC
signatures, and submits them to the bn ingest API. Run 'openintel run -h' for
flags.
`

const (
	submitDeadline      = 30 * time.Second
	reconnectMaxRetries = 5
)

func main() {
	if len(os.Args) < 2 {
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	var err error
	switch os.Args[1] {
	case "run":
		err = runCmd(ctx, os.Args[2:], os.Stdout, os.Stderr)
	case "-h", "--help", "help":
		fmt.Fprint(os.Stdout, usage)
		return
	default:
		fmt.Fprintf(os.Stderr, "unknown subcommand %q\n\n%s", os.Args[1], usage)
		os.Exit(2)
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "openintel: %v\n", err)
		os.Exit(1)
	}
}

type runOptions struct {
	dataDir          string
	stateDir         string
	apiAddr          string
	dryRun           bool
	parallelism      int
	maxBundlesPerSec float64
	metricsAddr      string
	summaryJSON      string
	algos            map[int32]bool
}

var algoFamilies = map[string][]int32{
	"ecdsa": {13, 14},
	"eddsa": {15, 16},
}

func parseAlgos(s string) (map[int32]bool, error) {
	out := map[int32]bool{}
	for _, name := range strings.Split(s, ",") {
		name = strings.TrimSpace(name)
		if name == "" {
			continue
		}
		algs, ok := algoFamilies[name]
		if !ok {
			return nil, fmt.Errorf("unknown algorithm family %q (want ecdsa and/or eddsa)", name)
		}
		for _, a := range algs {
			out[a] = true
		}
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("selects no algorithm family (want a comma-separated subset of: ecdsa, eddsa)")
	}
	return out, nil
}

func parseRunFlags(args []string, out io.Writer) (runOptions, error) {
	fs := flag.NewFlagSet("run", flag.ContinueOnError)
	fs.SetOutput(out)

	dataDir := fs.String("data-dir", "", "root directory of mirrored fdns Parquet, walked recursively (required)")
	stateDir := fs.String("state-dir", "openintel-state", "done-marker directory for resume; clear it to force a full re-extract")
	apiAddr := fs.String("api-addr", "", "bn ingest gRPC address host:port (required unless --dry-run)")
	dryRun := fs.Bool("dry-run", false, "parse+verify but submit nothing; print the summary only")
	parallelism := fs.Int("parallelism", 1, "number of concurrent verify workers, each processing one date-partition at a time; RAM-bounded (budget ~10-22 GiB per worker)")
	fs.IntVar(parallelism, "j", 1, "alias for --parallelism")
	maxBundlesPerSec := fs.Float64("max-bundles-per-sec", 0, "cap live Bundle submission to this many bundles/sec (zero-burst; unset = unlimited)")
	metricsAddr := fs.String("metrics-addr", "", "host:port to serve Prometheus /metrics on, e.g. 0.0.0.0:9100 (empty = off)")
	summaryJSON := fs.String("summary-json", "", "write the run summary as JSON to this path (empty = off)")
	algos := fs.String("algos", "ecdsa,eddsa", "comma-separated DNSSEC algorithm families to verify+submit: ecdsa (13/14), eddsa (15/16)")

	if err := fs.Parse(args); err != nil {
		return runOptions{}, err
	}

	selectedAlgos, err := parseAlgos(*algos)
	if err != nil {
		return runOptions{}, fmt.Errorf("--algos %w", err)
	}

	opts := runOptions{
		dataDir:     *dataDir,
		stateDir:    *stateDir,
		apiAddr:     *apiAddr,
		dryRun:      *dryRun,
		parallelism: *parallelism,
		metricsAddr: *metricsAddr,
		summaryJSON: *summaryJSON,
		algos:       selectedAlgos,
	}

	if opts.dataDir == "" {
		return runOptions{}, errors.New("--data-dir is required")
	}
	info, err := os.Stat(opts.dataDir)
	if err != nil {
		return runOptions{}, fmt.Errorf("--data-dir %q: %w", opts.dataDir, err)
	}
	if !info.IsDir() {
		return runOptions{}, fmt.Errorf("--data-dir %q is not a directory", opts.dataDir)
	}

	if opts.stateDir == "" {
		return runOptions{}, errors.New("--state-dir must not be empty")
	}

	if opts.parallelism < 1 {
		return runOptions{}, fmt.Errorf("--parallelism must be >= 1, got %d", opts.parallelism)
	}

	provided := false
	fs.Visit(func(f *flag.Flag) {
		if f.Name == "max-bundles-per-sec" {
			provided = true
		}
	})
	if provided {
		if err := pace.CheckRate(*maxBundlesPerSec); err != nil {
			return runOptions{}, fmt.Errorf("--max-bundles-per-sec %w", err)
		}
		opts.maxBundlesPerSec = *maxBundlesPerSec
	}

	if opts.dryRun {
		if provided {
			return runOptions{}, errors.New("--max-bundles-per-sec governs live submission; it has no effect with --dry-run")
		}
		if opts.metricsAddr != "" {
			return runOptions{}, errors.New("--metrics-addr serves a live run; it has no effect with --dry-run")
		}
	}

	if !opts.dryRun && opts.apiAddr == "" {
		return runOptions{}, errors.New("--api-addr is required unless --dry-run is set")
	}

	return opts, nil
}

func runCmd(ctx context.Context, args []string, stdout, stderr *os.File) error {
	opts, err := parseRunFlags(args, stderr)
	if err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}

	potCfg, err := pace.SharedPotConfigFromEnv()
	if err != nil {
		return fmt.Errorf("shared pot: %w", err)
	}
	var (
		localPacer  *pace.Pacer
		sharedPacer *pace.SharedPacer
		metrics     *openintel.Metrics
	)
	if !opts.dryRun {
		potSink := pace.MetricsSink(pace.NoopSink{})
		if opts.metricsAddr != "" {
			metrics = openintel.NewMetrics()
			potSink = metrics.SharedPotSink()
			ln, err := net.Listen("tcp", opts.metricsAddr)
			if err != nil {
				return fmt.Errorf("--metrics-addr %q: %w", opts.metricsAddr, err)
			}
			go func() {
				if serveErr := metrics.Serve(ctx, ln); serveErr != nil {
					fmt.Fprintf(stderr, "openintel: metrics server: %v\n", serveErr)
				}
			}()
			fmt.Fprintf(stderr, "openintel: serving /metrics on %s\n", opts.metricsAddr)
		}
		if opts.maxBundlesPerSec > 0 {
			localPacer = pace.NewPacer(opts.maxBundlesPerSec)
		}
		if potCfg != nil {
			store, err := pace.NewRedisStore(potCfg.URL)
			if err != nil {
				return fmt.Errorf("shared pot: %w", err)
			}
			defer store.Close()
			sharedPacer = pace.NewSharedPacer(store, pace.NewRealTimer(), potCfg.FailMode, potSink)
		}
		if localPacer != nil || sharedPacer != nil {
			localDesc := "off"
			if opts.maxBundlesPerSec > 0 {
				localDesc = fmt.Sprintf("%g/s", opts.maxBundlesPerSec)
			}
			sharedDesc := "off"
			if potCfg != nil {
				sharedDesc = fmt.Sprintf("%s (fail-%s)", potCfg.URL, potCfg.FailMode)
			}
			fmt.Fprintf(stderr, "openintel: submit governor active — max_bundles_per_sec=%s shared_pot=%s\n", localDesc, sharedDesc)
		}
	}

	wrap := func(raw openintel.SubmitSink) openintel.SubmitSink {
		s := openintel.NewPacedSink(localPacer, sharedPacer, raw)
		if metrics != nil {
			s = metrics.WrapSink(s)
		}
		return s
	}

	var newSink func() (openintel.SubmitSink, error)
	if opts.dryRun {
		newSink = func() (openintel.SubmitSink, error) {
			return wrap(&openintel.CountingSink{}), nil
		}
	} else {
		conn, err := grpc.NewClient(opts.apiAddr, grpc.WithTransportCredentials(insecure.NewCredentials()))
		if err != nil {
			return fmt.Errorf("dial %s: %w", opts.apiAddr, err)
		}
		defer conn.Close()
		client := bnv1.NewIngestServiceClient(conn)
		newSink = func() (openintel.SubmitSink, error) {
			gs, err := openintel.NewGrpcSubmitSink(ctx, client, submitDeadline, reconnectMaxRetries)
			if err != nil {
				return nil, fmt.Errorf("open SubmitStream to %s: %w", opts.apiAddr, err)
			}
			return wrap(gs), nil
		}
	}

	stats, err := openintel.Run(ctx, openintel.RunConfig{
		DataDir:     opts.dataDir,
		StateDir:    opts.stateDir,
		Dedup:       true,
		Parallelism: opts.parallelism,
		Algos:       opts.algos,
		NewSink:     newSink,
		Progress:    stderr,
	})
	if err != nil {
		return err
	}

	if opts.dryRun {
		fmt.Fprintln(stdout, "DRY-RUN: nothing submitted")
	}
	fmt.Fprint(stdout, stats.Report())
	if opts.summaryJSON != "" {
		b, err := stats.JSON()
		if err != nil {
			return fmt.Errorf("write --summary-json %s: %w", opts.summaryJSON, err)
		}
		if err := os.WriteFile(opts.summaryJSON, b, 0o644); err != nil {
			return fmt.Errorf("write --summary-json %s: %w", opts.summaryJSON, err)
		}
	}
	return nil
}
