package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"syscall"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/spf13/cobra"

	"bn/internal/amqp"
	"bn/internal/cache"
	"bn/internal/ingest/worker"
	pgmig "bn/internal/migrations/pg"
	"bn/internal/params"
	"bn/internal/pgpool"
	"bn/internal/pgstore"
	"bn/internal/registry"
	"bn/internal/registryboot"
	"bn/internal/reuse"
	"bn/internal/schedqueue"
	"bn/internal/smallbloom"
	"bn/internal/smallnonce"
	"bn/internal/telemetry"
	v1 "bn/schemas/gen/go/biased_nonces/v1"
)

const registryFinishTimeout = 30 * time.Second

const registryRebuildWorkers = 12

func rebuildWorkersFor(concurrency int) int { return min(registryRebuildWorkers, concurrency) }

const defaultSmallNonceBloomDir = "data/small-nonce-bloom"

type loadedBloom struct {
	filter  *smallbloom.Filter
	confirm smallbloom.Confirmer
}

const defaultIngestConcurrency = 32

const sourceStatsFlushInterval = 2 * time.Second

func resolveIngestConcurrency(cmd *cobra.Command, flagVal int) (int, error) {
	v := flagVal
	if !cmd.Flags().Changed("ingest-concurrency") {
		if env, ok := os.LookupEnv("BN_INGEST_CONCURRENCY"); ok {
			parsed, err := strconv.Atoi(env)
			if err != nil {
				return 0, fmt.Errorf("BN_INGEST_CONCURRENCY %q: %w", env, err)
			}
			v = parsed
		}
	}
	if v < 1 {
		return 0, fmt.Errorf("ingest concurrency must be >= 1, got %d", v)
	}
	if v > math.MaxInt32 {
		return 0, fmt.Errorf("ingest concurrency must be <= %d (it sizes the int32 PG pool), got %d", math.MaxInt32, v)
	}
	return v, nil
}

func resolveOneShotIngest() (bool, error) {
	env, ok := os.LookupEnv("BN_INGEST_ONESHOT")
	if !ok {
		return true, nil
	}
	v, err := strconv.ParseBool(env)
	if err != nil {
		return false, fmt.Errorf("BN_INGEST_ONESHOT %q: %w", env, err)
	}
	return v, nil
}

const defaultReuseConcurrency = 8

const maxReuseConcurrency = 1024

func resolveReuseConcurrency(cmd *cobra.Command, flagVal int) (int, error) {
	v := flagVal
	if !cmd.Flags().Changed("reuse-concurrency") {
		if env, ok := os.LookupEnv("BN_REUSE_CONCURRENCY"); ok {
			parsed, err := strconv.Atoi(env)
			if err != nil {
				return 0, fmt.Errorf("BN_REUSE_CONCURRENCY %q: %w", env, err)
			}
			v = parsed
		}
	}
	if v < 1 {
		return 0, fmt.Errorf("reuse concurrency must be >= 1, got %d", v)
	}
	if v > maxReuseConcurrency {
		return 0, fmt.Errorf("reuse concurrency must be <= %d, got %d", maxReuseConcurrency, v)
	}
	return v, nil
}

func ingestWorkerCmd() *cobra.Command {
	var pgURL, amqpURL string
	var attackParamsSource, attackParamsConfig string
	var refreshInterval time.Duration
	var ingestConcurrency int
	var reuseConcurrency int
	var reusePollInterval time.Duration
	var reuseMaxComponentNodes int
	var registryDir string
	var smallNonceBloomDir string
	var smallNonceBloomMaxBits int
	var smallNonceBloomFP float64
	cmd := &cobra.Command{
		Use:   "ingest-worker",
		Short: "Consume sig.ingest: dedup, persist, schedule",
		RunE: func(cmd *cobra.Command, _ []string) error {
			pg, err := requireConn(pgURL, "BN_PG_URL", "--pg-url")
			if err != nil {
				return err
			}
			aq, err := requireConn(amqpURL, "BN_AMQP_URL", "--amqp-url")
			if err != nil {
				return err
			}
			concurrency, err := resolveIngestConcurrency(cmd, ingestConcurrency)
			if err != nil {
				return err
			}
			oneshot, err := resolveOneShotIngest()
			if err != nil {
				return err
			}
			reuseConc, err := resolveReuseConcurrency(cmd, reuseConcurrency)
			if err != nil {
				return err
			}
			ctx, stop := signal.NotifyContext(cmd.Context(), syscall.SIGINT, syscall.SIGTERM)
			defer stop()
			log := telemetry.NewLogger(slog.LevelInfo)

			if err := pgmig.RequireCurrent(ctx, pg); err != nil {
				return err
			}

			hostname, err := os.Hostname()
			if err != nil {
				return fmt.Errorf("read hostname: %w", err)
			}
			reg := telemetry.NewRegistry()
			wrappedReg := prometheus.WrapRegistererWith(
				telemetry.ProcessLabels("ingest-worker", buildRevision(), hostname),
				reg,
			)
			metrics := worker.NewMetrics(wrappedReg)

			pool, err := pgpool.NewWithMaxConns(ctx, pg, int32(concurrency)+7+int32(reuseConc-1))
			if err != nil {
				return fmt.Errorf("connect postgres: %w", err)
			}
			defer pool.Close()
			telemetry.StartPGPoolGauges(ctx, wrappedReg, pool)
			pgs := pgstore.New(pool)

			regDir, err := requireRegistryDir(registryDir)
			if err != nil {
				return err
			}
			nonceReg, err := registry.Open(regDir)
			if err != nil {
				return fmt.Errorf("open nonce registry: %w", err)
			}
			defer nonceReg.Close()
			pgs.UseNonceRegistry(nonceReg)

			pgs.UseOneShotIngest(oneshot)
			if oneshot {
				log.Info("ingest one-shot CTE fast path enabled (default; set BN_INGEST_ONESHOT=false to roll back)")
			} else {
				log.Warn("ingest one-shot CTE fast path DISABLED (BN_INGEST_ONESHOT=false) — using the slow transaction path")
			}

			if err := applyAttackParamsSource(ctx, pgs, log, attackParamsSource, attackParamsConfig); err != nil {
				return err
			}

			if err := pgs.RefreshTargeting(ctx); err != nil {
				return fmt.Errorf("initial targeting refresh: %w", err)
			}

			sources := cache.NewSources(pgs.LoadSources)
			if err := sources.Refresh(ctx); err != nil {
				return fmt.Errorf("initial sources refresh: %w", err)
			}

			pgs.UseSmallNonceRecovery(smallnonce.RecoverFunc())

			bloomDir := smallNonceBloomDir
			if bloomDir == "" {
				bloomDir = os.Getenv("BN_SMALL_NONCE_BLOOM_DIR")
			}
			if bloomDir == "" {
				bloomDir = defaultSmallNonceBloomDir
			}
			loaded := make(map[int16]loadedBloom)
			for _, sc := range smallbloom.SupportedCurves() {
				path := filepath.Join(bloomDir, sc.Name+".bloom")
				filter, lerr := smallbloom.OpenExisting(smallbloom.Params{
					Curve: sc.Curve, MaxBits: smallNonceBloomMaxBits, FP: smallNonceBloomFP, Path: path,
				}, log)
				if errors.Is(lerr, smallbloom.ErrNotBuilt) {
					log.Warn("small-nonce bloom not built; this curve's signatures will be REJECTED at "+
						"ingest until it is built with `bn build-small-nonce-bloom`", "curve", sc.Name, "path", path)
					continue
				}
				if lerr != nil {
					return fmt.Errorf("load small-nonce bloom for %s: %w", sc.Name, lerr)
				}
				defer filter.Close()
				confirm, cerr := smallbloom.NewConfirmer(sc.Curve, smallNonceBloomMaxBits)
				if cerr != nil {
					return fmt.Errorf("build small-nonce confirm for %s: %w", sc.Name, cerr)
				}
				loaded[sc.Curve] = loadedBloom{filter: filter, confirm: confirm}
				log.Info("small-nonce bloom loaded", "curve", sc.Name,
					"max_bits", smallNonceBloomMaxBits, "fp", smallNonceBloomFP, "path", path)
			}
			pgs.UseSmallNonceBloom(
				func(c int16, r []byte) bool {
					lb, ok := loaded[c]
					return ok && lb.filter.MayContainTwoSided(r)
				},
				func(c int16, r []byte) (uint64, bool, error) {
					lb, ok := loaded[c]
					if !ok {
						return 0, false, fmt.Errorf("small-nonce confirm invoked for curve %d with no loaded filter", c)
					}
					return lb.confirm.Resolve(r)
				},
			)
			pgs.UseSmallNonceGate(func(c int16) bool {
				_, ok := loaded[c]
				return smallbloom.SupportsCurve(c) && !ok
			})
			log.Info("small-nonce bloom coverage", "dir", bloomDir,
				"loaded", len(loaded), "capable", len(smallbloom.SupportedCurves()))

			pgs.UseSmallPrivatekey(smallnonce.PubkeyProbeKeyFunc(), smallnonce.SmallPrivatekeyRecoverFunc())

			hostBootID, err := registryboot.ReadHostBootID(registryboot.HostBootIDPath)
			if err != nil {
				return err
			}
			rebuild := func(ctx context.Context) error {
				return pgs.RebuildFromSignatures(ctx, rebuildWorkersFor(concurrency), log)
			}
			if err := registryboot.Prepare(ctx, pgs, hostBootID, rebuild,
				nonceReg.Flush); err != nil {
				return err
			}
			defer func() {
				if err := registryboot.Finish(context.Background(), pgs, nonceReg.Flush,
					registryFinishTimeout); err != nil {
					log.Error("could not record a clean nonce-registry shutdown; "+
						"the next boot will rebuild the registry from bn.signatures", "err", err)
				}
			}()

			slog.SetDefault(log)
			nShards, err := schedqueue.IngestShards()
			if err != nil {
				return err
			}
			ingestShards := schedqueue.AllShardQueues(schedqueue.IngestBase, nShards)
			perShardPrefetch := schedqueue.PerShardPrefetch(worker.PrefetchFor(concurrency), nShards)
			conns := make([]*amqp.Conn, 0, len(ingestShards))
			rawChans := make([]<-chan amqp.Delivery, 0, len(ingestShards))
			for _, q := range ingestShards {
				conn, err := amqp.Dial(aq)
				if err != nil {
					return fmt.Errorf("dial ingest shard %q: %w", q, err)
				}
				defer conn.Close()
				if err := conn.DeclareQueue(q); err != nil {
					return err
				}
				if err := conn.Qos(perShardPrefetch); err != nil {
					return err
				}
				raw, err := conn.Consume(q)
				if err != nil {
					return err
				}
				conns = append(conns, conn)
				rawChans = append(rawChans, raw)
			}
			ctx, stopFatalWatch, amqpFatal := amqp.WatchFatal(ctx, conns...)
			defer stopFatalWatch()
			connStates := make([]telemetry.ConnState, len(conns))
			for i, c := range conns {
				connStates[i] = c
			}
			telemetry.StartAMQPGauges(ctx, wrappedReg, connStates...)
			rawDeliveries := schedqueue.Merge(ctx, rawChans)
			deliveries := worker.Adapt(ctx, rawDeliveries)

			go refreshSources(ctx, log, sources, refreshInterval)

			listener, err := pgs.ListenReuse(ctx, log)
			if err != nil {
				return fmt.Errorf("listen reuse: %w", err)
			}
			defer listener.Close()
			solve := reuse.NewComponentSolver(reuseMaxComponentNodes, reuse.InlineSeedBudget, log)
			recoveryWorker, err := reuse.NewRecoveryWorker(
				pgs, listener, solve, reuseRecoveryMetrics{m: metrics}, reuseConc, reusePollInterval, log)
			if err != nil {
				return err
			}
			go func() {
				if err := recoveryWorker.Run(ctx); err != nil && !errors.Is(err, context.Canceled) {
					log.Error("reuse recovery worker stopped", "err", err)
				}
			}()
			log.Info("reuse recovery worker started",
				"poll_interval", reusePollInterval, "max_component_nodes", reuseMaxComponentNodes,
				"concurrency", reuseConc)

			targetingListener, err := pgs.ListenTargeting(ctx, log)
			if err != nil {
				return fmt.Errorf("listen attack_targeting: %w", err)
			}
			defer targetingListener.Close()
			go func() {
				if err := targetingRefreshLoop(ctx, pgs, targetingListener, reusePollInterval, log); err != nil &&
					!errors.Is(err, context.Canceled) {
					log.Error("targeting refresh loop stopped", "err", err)
				}
			}()
			log.Info("targeting refresh loop started", "poll_interval", reusePollInterval)

			scheduleNotifier, err := pgs.StartScheduleNotifier(ctx, log)
			if err != nil {
				return fmt.Errorf("start schedule notifier: %w", err)
			}
			defer scheduleNotifier.Close()
			log.Info("schedule notifier started")

			metricsAddr, err := resolveMetricsAddr(cmd)
			if err != nil {
				return err
			}
			if metricsAddr != "" {
				go func() {
					if err := telemetry.ListenAndServe(ctx, metricsAddr, reg); err != nil {
						log.Error("metrics listener failed", "err", err)
					}
				}()
				log.Info("metrics listener started", "addr", metricsAddr)
			}

			flushLoopCtx, stopFlushLoop := context.WithCancel(ctx)
			flushDone := make(chan struct{})
			go func() {
				defer close(flushDone)
				sourceStatsFlushLoop(flushLoopCtx, pgs, sourceStatsFlushInterval, log)
			}()

			log.Info("ingest worker consuming", "shards", len(ingestShards), "concurrency", concurrency)
			runErr := worker.New(pgs, sources, log, metrics).Run(ctx, deliveries, concurrency, nil)

			stopFlushLoop()
			<-flushDone
			flushCtx, cancelFlush := context.WithTimeout(context.Background(), 10*time.Second)
			if err := pgs.FlushSourceStats(flushCtx); err != nil {
				log.Warn("final source_stats flush failed; rollup will lag until reconcile", "err", err)
			}
			cancelFlush()

			if runErr != nil && !errors.Is(runErr, context.Canceled) {
				return fmt.Errorf("worker run: %w", runErr)
			}
			if ferr := amqpFatal(); ferr != nil {
				return fmt.Errorf("amqp: terminal broker error: %w", ferr)
			}
			return nil
		},
	}
	cmd.Flags().StringVar(&pgURL, "pg-url", "", "PostgreSQL connection URL (or set BN_PG_URL)")
	cmd.Flags().StringVar(&amqpURL, "amqp-url", "", "RabbitMQ AMQP URL (or set BN_AMQP_URL)")
	cmd.Flags().DurationVar(&refreshInterval, "sources-refresh-interval", 30*time.Second,
		"bn.sources cache refresh interval")
	cmd.Flags().IntVar(&ingestConcurrency, "ingest-concurrency", defaultIngestConcurrency,
		"in-process ingest pool size; bundles route to a slot by pubkey hash so a "+
			"key's bundles stay serial (or set BN_INGEST_CONCURRENCY)")
	cmd.Flags().StringVar(&attackParamsSource, "attack-params-source", "",
		"scheduler source: 'config' (compute the overhead-law formula from "+
			"--attack-params-config), 'tuned' (read seeded bn.attack_params rows), or "+
			"'off' (disable auto-scheduling — ingest only, for running experiments in "+
			"peace). Required (or set BN_ATTACK_PARAMS_SOURCE).")
	cmd.Flags().StringVar(&attackParamsConfig, "attack-params-config", "",
		"path to the formula config JSON (required when --attack-params-source=config; "+
			"or set BN_ATTACK_PARAMS_CONFIG)")
	cmd.Flags().DurationVar(&reusePollInterval, "reuse-poll-interval", 30*time.Second,
		"reuse recovery: fallback poll interval when no NOTIFY arrives (the pending-reuse "+
			"queue is drained promptly on notification; this only bounds the miss latency)")
	cmd.Flags().IntVar(&reuseMaxComponentNodes, "reuse-max-component-nodes", 4096,
		"reuse recovery: skip (with a loud log) any cyclic component larger than this many graph nodes")
	cmd.Flags().IntVar(&reuseConcurrency, "reuse-concurrency", defaultReuseConcurrency,
		"reuse recovery: number of work-stealing drain goroutines over the pending-reuse "+
			"FOR UPDATE SKIP LOCKED claim; bounds a mega-key backlog's drain latency (the PG "+
			"pool is widened to match, or set BN_REUSE_CONCURRENCY)")
	cmd.Flags().StringVar(&registryDir, "registry-dir", "",
		"directory holding the embedded (curve, r) nonce registry (or set "+
			"BN_REGISTRY_DIR). Required: there is no safe default, and pointing it at the "+
			"wrong path silently starts from an empty registry, reporting every nonce as a "+
			"first sighting. In the live deployment it sits on the DATA_DIR pool alongside Postgres.")
	cmd.Flags().StringVar(&smallNonceBloomDir, "small-nonce-bloom-dir", "",
		"directory holding the resident per-curve small-nonce Bloom filters, one "+
			"<curve>.bloom file per non-brainpool curve, built offline by `bn "+
			"build-small-nonce-bloom`. Default "+defaultSmallNonceBloomDir+" (or set "+
			"BN_SMALL_NONCE_BLOOM_DIR). Must sit on an SSD/RAM tier, never the HDD pool. A curve "+
			"whose filter is absent cannot be ingested (fail loud at ingest).")
	cmd.Flags().IntVar(&smallNonceBloomMaxBits, "small-nonce-bloom-max-bits", 32,
		"detect nonces k < 2^N via the Bloom (max 32); must match the filters as built")
	cmd.Flags().Float64Var(&smallNonceBloomFP, "small-nonce-bloom-fp", 1e-6,
		"Bloom false-positive rate; sets the filter's RAM size (1e-6 ≈ 14.4 GB at 32 bits, "+
			"1e-4 ≈ 9.6 GB). Lower is cheaper on confirm CPU, RAM is the free axis")
	return cmd
}

type reuseRecoveryMetrics struct{ m *worker.Metrics }

func (r reuseRecoveryMetrics) ReuseKeysBroken(cause pgstore.RecoveryCause, n int) {
	switch cause {
	case pgstore.CauseSharedNonce:
		r.m.KeysStatusTransition.WithLabelValues("active", "broken_sharednonce").Add(float64(n))
	case pgstore.CauseDupNonce:
		r.m.KeysStatusTransition.WithLabelValues("active", "broken_dupnonce").Add(float64(n))
	}
}

func (r reuseRecoveryMetrics) ReuseComponentsSkipped(curve int16, n int) {
	r.m.ReuseComponentSkipped.WithLabelValues(v1.Curve(curve).String()).Add(float64(n))
}

func (r reuseRecoveryMetrics) ReuseDeadlocks(n int) {
	r.m.ReuseDeadlock.Add(float64(n))
}

func requireRegistryDir(flagVal string) (string, error) {
	if flagVal != "" {
		return flagVal, nil
	}
	if v, ok := os.LookupEnv("BN_REGISTRY_DIR"); ok && v != "" {
		return v, nil
	}
	return "", fmt.Errorf("no nonce registry directory: set BN_REGISTRY_DIR or pass --registry-dir")
}

func applyAttackParamsSource(ctx context.Context, pgs *pgstore.Store, log *slog.Logger, sourceFlag, configFlag string) error {
	source := sourceFlag
	if source == "" {
		source = os.Getenv("BN_ATTACK_PARAMS_SOURCE")
	}
	switch source {
	case "config":
		path := configFlag
		if path == "" {
			path = os.Getenv("BN_ATTACK_PARAMS_CONFIG")
		}
		if path == "" {
			return fmt.Errorf("--attack-params-source=config requires --attack-params-config (or BN_ATTACK_PARAMS_CONFIG)")
		}
		cfg, err := params.Load(path)
		if err != nil {
			return err
		}
		pgs.UseConfigScheduler(cfg)
		log.Info("scheduler source: config (overhead-law formula)", "config", path)
		return nil
	case "tuned":
		n, err := pgs.ActiveParamsCount(ctx)
		if err != nil {
			return err
		}
		if n == 0 {
			return fmt.Errorf("--attack-params-source=tuned but bn.attack_params has no active rows; seed them (bn seed-attack-params) or use config mode")
		}
		log.Info("scheduler source: tuned (seeded bn.attack_params)", "active_rows", n)
		return nil
	case "off":
		pgs.DisableScheduling()
		log.Info("scheduler source: off (auto-scheduling disabled; ingest, recovery, and reuse detection continue)")
		return nil
	case "":
		return fmt.Errorf("--attack-params-source is required (config|tuned|off); or set BN_ATTACK_PARAMS_SOURCE")
	default:
		return fmt.Errorf("--attack-params-source must be 'config', 'tuned', or 'off', got %q", source)
	}
}

func sourceStatsFlushLoop(ctx context.Context, pgs *pgstore.Store, interval time.Duration, log *slog.Logger) {
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			if err := pgs.FlushSourceStats(ctx); err != nil && ctx.Err() == nil {
				log.Warn("source_stats flush failed; retrying next tick", "err", err)
			}
		}
	}
}

type targetingListener interface {
	C() <-chan struct{}
}

func targetingRefreshLoop(ctx context.Context, pgs *pgstore.Store, l targetingListener, pollInterval time.Duration, log *slog.Logger) error {
	poll := time.NewTicker(pollInterval)
	defer poll.Stop()
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-l.C():
		case <-poll.C:
		}
		if err := pgs.RefreshTargeting(ctx); err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			log.Warn("targeting snapshot refresh failed; retrying next cycle", "err", err)
		}
	}
}
