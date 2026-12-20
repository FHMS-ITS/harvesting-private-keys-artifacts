package main

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/spf13/cobra"

	"bn/internal/amqp"
	"bn/internal/chstore"
	"bn/internal/experiment"
	"bn/internal/params"
	"bn/internal/pgstore"
	"bn/internal/schedqueue"
	"bn/internal/schedule"
	"bn/internal/window"
)

func experimentCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "experiment",
		Short: "Imperative attack dispatch (run / status / list)",
	}
	cmd.AddCommand(experimentRunCmd(), experimentStatusCmd(), experimentListCmd())
	return cmd
}

func openLedger(ctx context.Context, flagVal string) (*chstore.Store, error) {
	url, err := requireConn(flagVal, "BN_CH_URL", "--ch-url")
	if err != nil {
		return nil, err
	}
	ch, err := chstore.Open(url)
	if err != nil {
		return nil, err
	}
	if err := ch.Ping(ctx); err != nil {
		return nil, errors.Join(err, ch.Close())
	}
	return ch, nil
}

func experimentRunCmd() *cobra.Command {
	var (
		pgURL, chURL, amqpURL, configPath    string
		source, curveStr, algoStr            string
		typeStr, position, biasStr, countStr string
		offsets                              []int
		offsetStep                           int
		atBreakover                          bool
		biasLoss                             float64
		reduction, reductionParams, name     string
		windowModeStr                        string
		stride                               int
		limit, rate                          int
		pubkeysHex                           []string
		dryRun, watch                        bool
		watchTimeout                         time.Duration
	)
	cmd := &cobra.Command{
		Use:   "run",
		Short: "Dispatch a campaign of operator-chosen cells against an ingested population",
		RunE: func(cmd *cobra.Command, _ []string) error {
			url, err := requireConn(pgURL, "BN_PG_URL", "--pg-url")
			if err != nil {
				return err
			}
			cfgPath := configPath
			if cfgPath == "" {
				cfgPath = os.Getenv("BN_ATTACK_PARAMS_CONFIG")
			}
			if cfgPath == "" {
				return fmt.Errorf("--attack-params-config is required (or set BN_ATTACK_PARAMS_CONFIG)")
			}
			cfg, err := params.Load(cfgPath)
			if err != nil {
				return err
			}
			spec, err := buildCellSpec(cmd, cfg, cellFlags{
				source: source, curveStr: curveStr, algoStr: algoStr, typeStr: typeStr,
				position: position, offsets: offsets, offsetStep: offsetStep, biasStr: biasStr,
				countStr: countStr, atBreakover: atBreakover, biasLoss: biasLoss,
				reduction: reduction, reductionParams: reductionParams,
			})
			if err != nil {
				return err
			}

			pubkeys, err := decodePubkeys(pubkeysHex)
			if err != nil {
				return err
			}
			windowMode, err := window.ParseMode(windowModeStr)
			if err != nil {
				return err
			}
			if err := applyLiveSlideCaps(); err != nil {
				return err
			}
			specJSON, err := provenanceJSON(spec, curveStr, algoStr, typeStr, limit)
			if err != nil {
				return err
			}

			ctx := cmd.Context()
			pool, err := newPgPool(ctx, url)
			if err != nil {
				return fmt.Errorf("connect postgres: %w", err)
			}
			defer pool.Close()
			store := pgstore.New(pool)
			ch, err := openLedger(ctx, chURL)
			if err != nil {
				return err
			}
			defer ch.Close()
			rstore := experiment.ReconciledStore{Store: store, Deduper: experiment.Deduper{Ledger: ch}}

			var pub experiment.Publisher = noopPublisher{}
			if !dryRun {
				aq, err := requireConn(amqpURL, "BN_AMQP_URL", "--amqp-url")
				if err != nil {
					return err
				}
				nShards, err := schedqueue.Shards()
				if err != nil {
					return err
				}
				conn, err := amqp.Dial(aq)
				if err != nil {
					return fmt.Errorf("dial amqp: %w", err)
				}
				defer conn.Close()
				for _, q := range schedqueue.AllShardQueues(schedqueue.ScheduledBase, nShards) {
					if err := conn.DeclareQueue(q); err != nil {
						return err
					}
				}
				pub, err = schedule.NewBackpressurePublisher(conn, conn.QueueDepth,
					schedqueue.NewRoundRobin(schedqueue.ScheduledBase, nShards, 0), nShards,
					scheduleBackpressurePoll)
				if err != nil {
					return fmt.Errorf("build publisher: %w", err)
				}
			}

			res, err := experiment.Run(ctx, rstore, pub, cfg, spec, experiment.Options{
				Name: name, Limit: limit, Pubkeys: pubkeys, Rate: rate, DryRun: dryRun, SpecJSON: specJSON,
				WindowMode: windowMode, Stride: stride,
			})
			if err != nil {
				return err
			}
			printRunResult(cmd, res)
			if watch && !dryRun && res.JobsEnqueued > 0 {
				return watchExperiment(ctx, cmd, store, ch, res.Name, watchTimeout)
			}
			return nil
		},
	}
	f := cmd.Flags()
	f.StringVar(&pgURL, "pg-url", "", "PostgreSQL connection URL (or set BN_PG_URL)")
	f.StringVar(&chURL, "ch-url", "", "ClickHouse connection URL for the attempts ledger, every outcome (or set BN_CH_URL)")
	f.StringVar(&amqpURL, "amqp-url", "", "RabbitMQ AMQP URL (or set BN_AMQP_URL); required unless --dry-run — experiment jobs publish straight to attack.scheduled")
	f.StringVar(&configPath, "attack-params-config", "", "formula config JSON (or set BN_ATTACK_PARAMS_CONFIG)")
	f.StringVar(&source, "source", "", "population source: a registered bn.sources name or @pooled (required)")
	f.StringVar(&curveStr, "curve", "", "curve (secp256k1 … brainpoolp512r1) (required)")
	f.StringVar(&algoStr, "algo", "", "algo (ecdsa|schnorr|eddsa) (required)")
	f.StringVar(&typeStr, "type", "", "bias type (zero|common) (required)")
	f.StringVar(&position, "position", "", "bias position (prefix|suffix|offset) (required)")
	f.IntSliceVar(&offsets, "offset", nil, "explicit bit offset(s), repeatable (--position offset)")
	f.IntVar(&offsetStep, "offset-step", 0, "offset sweep stride; enumerates step,2*step,… (--position offset)")
	f.StringVar(&biasStr, "bias", "", "bias size(s): N, N..M (required)")
	f.StringVar(&countStr, "count", "", "explicit signature count(s): N, N..M (xor --at-breakover)")
	f.BoolVar(&atBreakover, "at-breakover", false, "derive the count per bias from the overhead law (xor --count)")
	f.Float64Var(&biasLoss, "bias-loss", 0, "override the formula bias_loss (--at-breakover)")
	f.StringVar(&reduction, "reduction", "", "reduction override (flatter|lll|bkz); default inherits the config")
	f.StringVar(&reductionParams, "reduction-params", "", "reduction params JSON override (e.g. {\"block_size\":20})")
	f.StringVar(&name, "name", "", "campaign name; a unique one is generated when omitted")
	f.StringVar(&windowModeStr, "window-mode", "none", "window traversal: none (oldest-N, default; deduped) | step (--stride) | tile (disjoint) | slide (every window) | tile2 (tile + half-offset) | tilehalf (half-offset only). step/tile/slide/tile2/tilehalf RE-ATTACK — they window even an already-attempted cell (results fold cumulatively)")
	f.IntVar(&stride, "stride", 0, "window stride for --window-mode step (S >= 2; unset otherwise)")
	f.IntVar(&limit, "limit", 0, "cap the population to the first N matching keys (0 = all)")
	f.IntVar(&rate, "rate", 0, "max jobs enqueued per second (0 = unbounded)")
	f.StringArrayVar(&pubkeysHex, "pubkey", nil, "restrict to these hex pubkey(s), repeatable")
	f.BoolVar(&dryRun, "dry-run", false, "print the plan (population, cells, dedup) without enqueuing")
	f.BoolVar(&watch, "watch", false, "after dispatch, poll until the campaign drains")
	f.DurationVar(&watchTimeout, "watch-timeout", 10*time.Minute, "max time to --watch")
	return cmd
}

func experimentStatusCmd() *cobra.Command {
	var pgURL, chURL string
	var watch bool
	var watchTimeout time.Duration
	cmd := &cobra.Command{
		Use:   "status <name>",
		Short: "Per-cell results + recovered keys for a campaign",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			url, err := requireConn(pgURL, "BN_PG_URL", "--pg-url")
			if err != nil {
				return err
			}
			ctx := cmd.Context()
			pool, err := newPgPool(ctx, url)
			if err != nil {
				return fmt.Errorf("connect postgres: %w", err)
			}
			defer pool.Close()
			store := pgstore.New(pool)
			ch, err := openLedger(ctx, chURL)
			if err != nil {
				return err
			}
			defer ch.Close()
			if watch {
				return watchExperiment(ctx, cmd, store, ch, args[0], watchTimeout)
			}
			st, err := experiment.ReconcileStatus(ctx, store, ch, args[0])
			if err != nil {
				return err
			}
			printStatus(cmd, st)
			return nil
		},
	}
	cmd.Flags().StringVar(&pgURL, "pg-url", "", "PostgreSQL connection URL (or set BN_PG_URL)")
	cmd.Flags().StringVar(&chURL, "ch-url", "", "ClickHouse connection URL for the attempts ledger, every outcome (or set BN_CH_URL)")
	cmd.Flags().BoolVar(&watch, "watch", false, "poll until the campaign drains")
	cmd.Flags().DurationVar(&watchTimeout, "watch-timeout", 10*time.Minute, "max time to --watch")
	return cmd
}

func experimentListCmd() *cobra.Command {
	var pgURL string
	cmd := &cobra.Command{
		Use:   "list",
		Short: "List campaigns, newest first",
		RunE: func(cmd *cobra.Command, _ []string) error {
			url, err := requireConn(pgURL, "BN_PG_URL", "--pg-url")
			if err != nil {
				return err
			}
			ctx := cmd.Context()
			pool, err := newPgPool(ctx, url)
			if err != nil {
				return fmt.Errorf("connect postgres: %w", err)
			}
			defer pool.Close()
			rows, err := pgstore.New(pool).ListExperiments(ctx)
			if err != nil {
				return err
			}
			w := tabwriter.NewWriter(cmd.OutOrStdout(), 0, 2, 2, ' ', 0)
			fmt.Fprintln(w, "CREATED\tJOBS\tNAME\tID")
			for _, e := range rows {
				fmt.Fprintf(w, "%s\t%d\t%s\t%s\n", e.CreatedAt.UTC().Format("2006-01-02 15:04"), e.Jobs, e.Name, e.ID)
			}
			if err := w.Flush(); err != nil {
				return fmt.Errorf("flush table: %w", err)
			}
			cmd.Printf("%d experiment(s)\n", len(rows))
			return nil
		},
	}
	cmd.Flags().StringVar(&pgURL, "pg-url", "", "PostgreSQL connection URL (or set BN_PG_URL)")
	return cmd
}

func parseBiasType(s string) (int16, error) {
	code, ok := params.BiasTypeCode[strings.ToLower(s)]
	if !ok {
		return 0, fmt.Errorf("unknown type %q (want zero|common)", s)
	}
	return code, nil
}

func expandRange(name, s string) ([]int, error) {
	if s == "" {
		return nil, fmt.Errorf("--%s is required", name)
	}
	r, err := params.ParseRange(s)
	if err != nil {
		return nil, fmt.Errorf("--%s: %w", name, err)
	}
	if r.Min == nil || r.Max == nil {
		return nil, fmt.Errorf("--%s %q must be a value or a closed range N..M (open ranges cannot enumerate)", name, s)
	}
	out := make([]int, 0, *r.Max-*r.Min+1)
	for v := *r.Min; v <= *r.Max; v++ {
		out = append(out, v)
	}
	return out, nil
}

func decodePubkeys(hexes []string) ([][]byte, error) {
	if len(hexes) == 0 {
		return nil, nil
	}
	out := make([][]byte, len(hexes))
	for i, h := range hexes {
		b, err := hex.DecodeString(strings.TrimPrefix(h, "0x"))
		if err != nil {
			return nil, fmt.Errorf("--pubkey %q is not hex: %w", h, err)
		}
		out[i] = b
	}
	return out, nil
}

func provenanceJSON(spec experiment.Spec, curveStr, algoStr, typeStr string, limit int) ([]byte, error) {
	prov := map[string]any{
		"source": spec.Source, "curve": strings.ToLower(curveStr), "algo": strings.ToLower(algoStr),
		"type": strings.ToLower(typeStr), "position": spec.Position,
		"biases": spec.Biases, "limit": limit,
	}
	if len(spec.Offsets) > 0 {
		prov["offsets"] = spec.Offsets
	}
	if spec.Mode == experiment.CountAtBreakover {
		prov["count_mode"] = "at-breakover"
		if spec.BiasLossOverride != nil {
			prov["bias_loss"] = *spec.BiasLossOverride
		}
	} else {
		prov["count_mode"] = "explicit"
		prov["counts"] = spec.Counts
	}
	if spec.Reduction != "" {
		prov["reduction"] = spec.Reduction
		prov["reduction_params"] = json.RawMessage(spec.ReductionParams)
	}
	b, err := json.Marshal(prov)
	if err != nil {
		return nil, fmt.Errorf("marshal provenance: %w", err)
	}
	return b, nil
}

func printRunResult(cmd *cobra.Command, res experiment.Result) {
	mode := "dispatched"
	if res.DryRun {
		mode = "DRY RUN — would dispatch"
	}
	windows := ""
	if res.WindowsDispatched > 0 {
		windows = fmt.Sprintf(" / %d window(s)", res.WindowsDispatched)
	}
	cmd.Printf("experiment %q: %s %d job(s)%s over %d key(s); %d cell-attempts, %d skipped (already attempted), %d key(s) exhausted\n",
		res.Name, mode, res.JobsEnqueued, windows, res.KeysMatched, res.CellsDispatched, res.CellsDeduped, res.KeysExhausted)
	cmd.Printf("  spec expanded to %d cell(s)\n", res.Cells)
	for _, s := range res.Skips {
		cmd.Printf("  dropped: %s\n", s)
	}
	if res.KeysMatched == 0 {
		cmd.Println("  no ACTIVE keys matched the population — nothing dispatched")
	}
}

func printStatus(cmd *cobra.Command, st pgstore.ExperimentStatus) {
	cmd.Printf("experiment %q (%s), created %s\n", st.Name, st.ID, st.CreatedAt.UTC().Format("2006-01-02 15:04"))
	cmd.Printf("  jobs: %d total, %d still in flight\n", st.Jobs, st.Pending)
	cmd.Printf("  spec: %s\n", string(st.Spec))
	w := tabwriter.NewWriter(cmd.OutOrStdout(), 0, 2, 2, ' ', 0)
	fmt.Fprintln(w, "  TYPE\tPOSITION\tBIAS\tCOUNT\tSUCCESS\tFAILURE\tERROR")
	for _, c := range st.Cells {
		fmt.Fprintf(w, "  %s\t%s\t%d\t%d\t%d\t%d\t%d\n",
			biasTypeName(c.BiasType), params.DecodeBiasPosition(c.BiasPosition), c.BiasSize, c.SignatureCount,
			c.Success, c.Failure, c.Error)
	}
	if err := w.Flush(); err != nil {
		cmd.PrintErrln("flush table:", err)
	}
	if len(st.Recovered) == 0 {
		cmd.Println("  recovered: none yet")
		return
	}
	cmd.Printf("  recovered %d key(s):\n", len(st.Recovered))
	for _, r := range st.Recovered {
		cmd.Printf("    pubkey=%x source=%s priv=%x\n", r.Pubkey, r.Source, r.PrivKey)
	}
}

func biasTypeName(code int16) string {
	switch code {
	case params.BiasTypeZeroCode:
		return "zero"
	case params.BiasTypeCommonCode:
		return "common"
	default:
		return fmt.Sprintf("bt=%d", code)
	}
}

func watchExperiment(ctx context.Context, cmd *cobra.Command, store *pgstore.Store, ch *chstore.Store, name string, timeout time.Duration) error {
	deadline := time.Now().Add(timeout)
	for {
		st, err := experiment.ReconcileStatus(ctx, store, ch, name)
		if err != nil {
			return err
		}
		printStatus(cmd, st)
		if st.Pending == 0 {
			cmd.Println("  campaign drained.")
			return nil
		}
		if time.Now().After(deadline) {
			cmd.Printf("  --watch-timeout reached with %d job(s) still in flight\n", st.Pending)
			return nil
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(2 * time.Second):
		}
	}
}
