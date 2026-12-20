package main

import (
	"fmt"
	"log/slog"
	"math"
	"os"
	"os/signal"
	"strconv"
	"syscall"
	"time"

	"github.com/spf13/cobra"

	"bn/internal/amqp"
	"bn/internal/params"
	"bn/internal/pgpool"
	"bn/internal/pgstore"
	"bn/internal/schedqueue"
	"bn/internal/schedule"
	"bn/internal/window"
)

func schedulePoolSize(concurrency int) (int32, error) {
	if concurrency < 1 {
		return 0, fmt.Errorf("--concurrency must be >= 1 (1 = serial), got %d", concurrency)
	}
	size := int64(concurrency) + int64(schedule.PoolConnReserve)
	if size > math.MaxInt32 {
		return 0, fmt.Errorf("--concurrency %d is too large: it sizes the PG pool to %d, which overflows int32", concurrency, size)
	}
	return int32(size), nil
}

const scheduleBackpressurePoll = 1 * time.Second

func scheduleCmd() *cobra.Command {
	var (
		pgURL, amqpURL, configPath string
		source, curveStr, algoStr  string
		limit, rateLimit           int
		concurrency                int
		pubkeysHex                 []string
		dryRun, reset              bool
		windowModeStr              string
		classTokens                []string
	)
	cmd := &cobra.Command{
		Use:   "schedule",
		Short: "Retroactively schedule HNP attacks on an already-ingested population (the twin of live autoscheduling)",
		Long: `Schedule the ingested, targeting-enabled population of one (curve, algo, source)
axis exactly as the live auto-scheduler would have: per key, over each currently-
feasible cell (the collapsed breakover frontier, filtered by the A1 per-source targeting
gate), the windows selected by that cell's targeting window_mode — none (oldest-N single
window), step, tile, slide, tile2 (base + half-offset tilings), or tilehalf (the
half-offset tiling only). --window-mode OVERRIDES that per-run
without changing targeting (the retroactive tilehalf catch-up lever). The @pooled axis is
windowed too, with a plan DERIVED from the union of its constituent sources' targeting. A key's feasible cells are
collected and bundled through the shared joint chunker into one shared-pool job per
(key, source) chunk (the union signature pool embedded ONCE with a per-cell window plan;
C→1 dedup), published DIRECTLY to attack.scheduled, bypassing the transactional
attack-outbox — so a retroactive schedule over a billion-row corpus does not drive
per-signature outbox write-amplification. Bulk 'bn backfill' does the ingest;
this does the scheduling.

The run resumes from a persisted per-axis cursor (bn.schedule_cursor), walking oldest
keys first and flushing the cursor once per key-page, so an interrupted run continues
where it stopped (re-doing at most one page of keys) and a completed run is idempotent.
Idempotency is the cursor ALONE: a re-run past the axis end schedules nothing and reports
"fully scheduled".
A window_mode change is forward-only for live; to re-apply the current mode to the
backlog, run with --reset (which re-emits from the start under the current mode).

--rate bounds the jobs/sec so the run cannot swamp RabbitMQ or the fleet. --concurrency (-j)
schedules that many keys in parallel per page; the dispatch loop is round-trip-latency-bound
(several serial Postgres round-trips per key), so parallelism multiplies keys/sec roughly
linearly up to the fleet drain rate. Keys within a page then complete out of order, but the
resume cursor still only advances to the page's contiguous successful prefix, so an
interrupted parallel run drops nothing (a later key that finished out of order is re-scheduled
on resume, never skipped).

--class is REQUIRED and names the attack classes this run schedules (bias_type-position pairs,
e.g. --class zero-prefix,zero-suffix,common-prefix,common-suffix); each must be targeting-enabled
for the source. There is no implicit "all enabled classes" default, so a run can never schedule a
class the operator did not name — in particular a --window-mode override (e.g. tilehalf) applies
ONLY to the named classes, never to an unnamed one like common-offset. A later run that
needs to cover an omitted class must re-walk with --reset: the shared axis cursor advances past the
keys this run scheduled, and the omitted class's own coverage watermark stays frozen (forward-only).

Requires --attack-params-config (config-mode formula). Results
settle exactly like the live auto-scheduler's jobs (every attempt folds into the ClickHouse
ledger; a genuine recovery hits bn.key_break_class/bn.keys) via the unchanged
result-handler.`,
		RunE: func(cmd *cobra.Command, _ []string) error {
			pg, err := requireConn(pgURL, "BN_PG_URL", "--pg-url")
			if err != nil {
				return err
			}
			curve, err := parseCurve(curveStr)
			if err != nil {
				return err
			}
			algo, err := parseAlgo(algoStr)
			if err != nil {
				return err
			}
			if source == "" {
				return fmt.Errorf("--source is required (a registered bn.sources name or @pooled)")
			}
			classes, err := pgstore.ParseScheduleClasses(classTokens)
			if err != nil {
				return err
			}
			poolSize, err := schedulePoolSize(concurrency)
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
			pubkeys, err := decodePubkeys(pubkeysHex)
			if err != nil {
				return err
			}
			if err := applyLiveSlideCaps(); err != nil {
				return err
			}

			ctx, stop := signal.NotifyContext(cmd.Context(), syscall.SIGINT, syscall.SIGTERM)
			defer stop()
			pool, err := pgpool.NewWithMaxConns(ctx, pg, poolSize)
			if err != nil {
				return fmt.Errorf("connect postgres: %w", err)
			}
			defer pool.Close()
			store := pgstore.New(pool)
			store.UseConfigScheduler(cfg)
			if err := store.RefreshTargeting(ctx); err != nil {
				return fmt.Errorf("load targeting snapshot: %w", err)
			}
			if cmd.Flags().Changed("window-mode") {
				mode, err := window.ParseMode(windowModeStr)
				if err != nil {
					return err
				}
				store.SetScheduleWindowModeOverride(mode)
			}

			if err := store.SetScheduleClasses(source, classes); err != nil {
				return err
			}

			pubs := []schedule.Publisher{noopPublisher{}}
			if !dryRun {
				aq, err := requireConn(amqpURL, "BN_AMQP_URL", "--amqp-url")
				if err != nil {
					return err
				}
				nShards, err := schedqueue.Shards()
				if err != nil {
					return err
				}
				feedShards := schedqueue.AllShardQueues(schedqueue.ScheduledBase, nShards)
				pubs = make([]schedule.Publisher, 0, concurrency)
				for i := 0; i < concurrency; i++ {
					conn, err := amqp.Dial(aq)
					if err != nil {
						return fmt.Errorf("dial amqp (publisher %d/%d): %w", i+1, concurrency, err)
					}
					defer conn.Close()
					for _, q := range feedShards {
						if err := conn.DeclareQueue(q); err != nil {
							return err
						}
					}
					pub, err := schedule.NewBackpressurePublisher(conn, conn.QueueDepth,
						schedqueue.NewRoundRobin(schedqueue.ScheduledBase, nShards, i), nShards,
						scheduleBackpressurePoll)
					if err != nil {
						return fmt.Errorf("build publisher %d/%d: %w", i+1, concurrency, err)
					}
					pubs = append(pubs, pub)
				}
			}

			jobsPerMessage := defaultDispatchJobsPerMessage
			if v, ok := os.LookupEnv("BN_SCHEDULE_JOBS_PER_MESSAGE"); ok {
				n, perr := strconv.Atoi(v)
				if perr != nil {
					return fmt.Errorf("BN_SCHEDULE_JOBS_PER_MESSAGE %q: %w", v, perr)
				}
				jobsPerMessage = n
			}
			batchTargetMs := 0
			if v, ok := os.LookupEnv("BN_SCHEDULE_BATCH_TARGET_MS"); ok {
				n, perr := strconv.Atoi(v)
				if perr != nil {
					return fmt.Errorf("BN_SCHEDULE_BATCH_TARGET_MS %q: %w", v, perr)
				}
				batchTargetMs = n
			}
			if batchTargetMs == 0 {
				batchTargetMs = pgstore.LiveSlideJobTargetMs()
			}

			log := slog.New(slog.NewTextHandler(os.Stderr, nil))
			res, err := schedule.Run(ctx, store, pubs, schedule.Options{
				Curve: curve, Algo: algo, Source: source,
				Limit: limit, Rate: rateLimit, Pubkeys: pubkeys, DryRun: dryRun, Reset: reset,
				Concurrency:    concurrency,
				Logger:         log,
				JobsPerMessage: jobsPerMessage,
				BatchBudgetUs:  int64(batchTargetMs) * 1000,
			})
			if err != nil {
				return err
			}
			printScheduleResult(cmd, res)
			return nil
		},
	}
	f := cmd.Flags()
	f.StringVar(&pgURL, "pg-url", "", "PostgreSQL connection URL (or set BN_PG_URL)")
	f.StringVar(&amqpURL, "amqp-url", "", "RabbitMQ AMQP URL (or set BN_AMQP_URL); required unless --dry-run")
	f.StringVar(&configPath, "attack-params-config", "", "formula config JSON (or set BN_ATTACK_PARAMS_CONFIG) (required)")
	f.StringVar(&source, "source", "", "axis source: a registered bn.sources name or @pooled (required)")
	f.StringVar(&curveStr, "curve", "", "curve: SECP256K1 … BRAINPOOLP512R1 | EDWARDS25519 | EDWARDS448 (required)")
	f.StringVar(&algoStr, "algo", "", "algo: ECDSA | SCHNORR | EDDSA (required)")
	f.IntVar(&limit, "limit", 0, "cap the keys scanned this run (0 = all remaining after the cursor)")
	f.IntVar(&rateLimit, "rate", 0, "max jobs published per second (0 = unbounded); throttles so the run cannot swamp RabbitMQ or the fleet")
	f.IntVarP(&concurrency, "concurrency", "j", 1, "keys scheduled in parallel per page (1 = serial); sizes the PG pool to match, so it is bounded by the server's max_connections headroom (the fleet holds none), not a fixed cap; multiplies throughput up to the fleet drain rate")
	f.StringArrayVar(&pubkeysHex, "pubkey", nil, "restrict to these hex pubkey(s), repeatable")
	f.BoolVar(&dryRun, "dry-run", false, "print the plan (keys scanned, jobs/cells/windows that would publish) without publishing or advancing the cursor")
	f.BoolVar(&reset, "reset", false, "ignore the persisted resume cursor and re-schedule the whole axis under the CURRENT window-mode (still advances the cursor as it goes)")
	f.StringVar(&windowModeStr, "window-mode", "", "OVERRIDE the window traversal for THIS run only (does NOT change stored targeting): none|step|tile|slide|tile2|tilehalf. Use `tilehalf` with --reset to retroactively backfill the half-offset windows over history while the live forward policy stays tile2. Unset = each cell's targeting window_mode (the faithful twin)")
	f.StringSliceVar(&classTokens, "class", nil, "REQUIRED: the attack classes this run schedules, as bias_type-position pairs (comma list or repeatable): bias_type ∈ {zero,common}, position ∈ {prefix,suffix,offset}. e.g. --class zero-prefix,zero-suffix,common-prefix,common-suffix. Each must be targeting-enabled for the source (fail loud otherwise). There is NO all-classes default — an unnamed class (e.g. common-offset) is never scheduled, so a --window-mode override cannot over-tile it")
	return cmd
}

func printScheduleResult(cmd *cobra.Command, res schedule.Result) {
	w := cmd.OutOrStdout()
	if res.DryRun {
		fmt.Fprintf(w, "DRY RUN schedule: %d key(s) scanned from cursor %d, %d shared-pool job(s) / %d cell(s) / %d window(s) would publish (%d boundary-overlap sig(s); nothing published, cursor unchanged)\n",
			res.KeysScanned, res.StartCursor, res.JobsPublished, res.CellsScheduled, res.WindowsScheduled, res.BoundaryOverlapSigs)
		return
	}
	if res.FullyScheduled {
		fmt.Fprintf(w, "schedule: axis fully scheduled at cursor %d — nothing new to schedule. Run with --reset to re-apply the current window-mode to the whole axis.\n",
			res.StartCursor)
		return
	}
	fmt.Fprintf(w, "schedule: %d key(s) scanned from cursor %d, %d shared-pool job(s) / %d cell(s) / %d window(s) published (%d boundary-overlap sig(s)), cursor now %d\n",
		res.KeysScanned, res.StartCursor, res.JobsPublished, res.CellsScheduled, res.WindowsScheduled, res.BoundaryOverlapSigs, res.LastCursor)
}
