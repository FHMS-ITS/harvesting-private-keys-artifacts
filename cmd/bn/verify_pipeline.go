package main

import (
	"fmt"
	"log/slog"
	"os/signal"
	"syscall"
	"time"

	"github.com/spf13/cobra"

	"bn/internal/chstore"
	"bn/internal/params"
	"bn/internal/telemetry"
	"bn/internal/verify/corpus"
	"bn/internal/verify/runner"
	v1 "bn/schemas/gen/go/biased_nonces/v1"
)

func verifyPipelineCmd() *cobra.Command {
	var (
		corpusDirs  []string
		apiAddr     string
		pgURL       string
		chURL       string
		paramsPath  string
		manifest    string
		caseIDs     []string
		concurrency int
		pollMS      int
		reportPath  string
	)
	cmd := &cobra.Command{
		Use:   "verify-pipeline",
		Short: "Drive a verification corpus through the live controller stack",
		Long: `Submit every VerifyCase in the supplied corpus directories to the
running bn api, then poll bn.keys for each case's pubkey until it
reaches the expected terminal state. An ACTIVE expectation (an
unbiased control) passes only once the attempts ledger holds exactly
the cells that Feasible on --attack-params-config schedules for the
bundle, all FAILURE, and no break class is recorded; a case with no
scheduled cell is refused before any submission. Cases run concurrently with a
bounded fan-out (--concurrency). The runner does not impose a global
deadline — use Ctrl-C if the pipeline is stuck.

Re-runs do not auto-purge state (run "bn purge --apply" between
sessions for a clean slate). Cases with unique pubkeys mean a re-run
without purge still produces the same per-case verdicts.`,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if len(corpusDirs) == 0 {
				return fmt.Errorf("--corpus is required (pass at least once)")
			}
			api, err := requireConn(apiAddr, "BN_API_ADDR", "--api-addr")
			if err != nil {
				return err
			}
			pg, err := requireConn(pgURL, "BN_PG_URL", "--pg-url")
			if err != nil {
				return err
			}
			ch, err := requireConn(chURL, "BN_CH_URL", "--ch-url")
			if err != nil {
				return err
			}
			if paramsPath == "" {
				return fmt.Errorf("--attack-params-config is required")
			}
			if len(caseIDs) > 0 && manifest == "" {
				return fmt.Errorf("--case-id requires --case-manifest")
			}
			cfg, err := params.Load(paramsPath)
			if err != nil {
				return fmt.Errorf("--attack-params-config %s: %w", paramsPath, err)
			}

			cases, err := loadAllCorpus(corpusDirs)
			if err != nil {
				return err
			}
			if manifest != "" {
				m, err := corpus.LoadManifest(manifest)
				if err != nil {
					return err
				}
				if cases, err = m.Apply(cases); err != nil {
					return err
				}
				if len(caseIDs) > 0 {
					if cases, err = corpus.SelectIDs(cases, caseIDs); err != nil {
						return err
					}
				}
			}

			ctx, stop := signal.NotifyContext(cmd.Context(), syscall.SIGINT, syscall.SIGTERM)
			defer stop()

			ledger, err := chstore.Open(ch)
			if err != nil {
				return err
			}
			defer ledger.Close()
			if err := ledger.Ping(ctx); err != nil {
				return err
			}

			log := telemetry.NewLogger(slog.LevelInfo)
			opts := runner.Options{
				Cases:        cases,
				APIAddr:      api,
				PGURL:        pg,
				Ledger:       ledger,
				AttackParams: cfg,
				Concurrency:  concurrency,
				PollInterval: time.Duration(pollMS) * time.Millisecond,
				ReportPath:   reportPath,
				Stdout:       cmd.OutOrStdout(),
				Log:          log,
			}
			_, err = runner.Run(ctx, opts)
			return err
		},
	}
	cmd.Flags().StringSliceVar(&corpusDirs, "corpus", nil,
		"directory of *.jsonl VerifyCase files; may be repeated (required, at least once)")
	cmd.Flags().StringVar(&apiAddr, "api-addr", "",
		"gRPC address of the running bn api (or set BN_API_ADDR; e.g. localhost:50051)")
	cmd.Flags().StringVar(&pgURL, "pg-url", "",
		"PostgreSQL connection URL (or set BN_PG_URL)")
	cmd.Flags().StringVar(&chURL, "ch-url", "",
		"ClickHouse URL of the attempts ledger (or set BN_CH_URL)")
	cmd.Flags().StringVar(&paramsPath, "attack-params-config", "",
		"the attack-params config the scheduler runs (required)")
	cmd.Flags().StringVar(&manifest, "case-manifest", "",
		"case manifest selecting the cases to run (absent: every corpus case)")
	cmd.Flags().StringArrayVar(&caseIDs, "case-id", nil,
		"run only this case of the manifest selection; may be repeated (requires --case-manifest)")
	cmd.Flags().IntVar(&concurrency, "concurrency", 8,
		"max concurrent in-flight cases")
	cmd.Flags().IntVar(&pollMS, "poll-interval-ms", 200,
		"poll interval per case, in milliseconds")
	cmd.Flags().StringVar(&reportPath, "report-json", "",
		"if set, write a JSON Report to this path at end of run")
	return cmd
}

func loadAllCorpus(dirs []string) ([]*v1.VerifyCase, error) {
	seenID := map[string]string{}
	var all []*v1.VerifyCase
	for _, dir := range dirs {
		cases, err := corpus.LoadDir(dir)
		if err != nil {
			return nil, err
		}
		for _, c := range cases {
			if prev, dup := seenID[c.GetId()]; dup {
				return nil, fmt.Errorf("duplicate case id %q across corpus dirs %q and %q",
					c.GetId(), prev, dir)
			}
			seenID[c.GetId()] = dir
			all = append(all, c)
		}
	}
	return all, nil
}
