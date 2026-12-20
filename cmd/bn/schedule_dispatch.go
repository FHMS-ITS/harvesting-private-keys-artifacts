package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"strconv"
	"syscall"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/spf13/cobra"

	"bn/internal/amqp"
	"bn/internal/brokerpolicy"
	"bn/internal/dispatch"
	pgmig "bn/internal/migrations/pg"
	"bn/internal/pgpool"
	"bn/internal/pgstore"
	"bn/internal/schedqueue"
	"bn/internal/telemetry"
)

const (
	defaultDispatchConcurrency    = 4
	defaultDispatchClaimBatch     = 64
	defaultDispatchBandSize       = 1000
	defaultDispatchLease          = 30 * time.Second
	defaultDispatchMaxRounds      = 8
	dispatchPoolReserve           = 4
	defaultDispatchJobsPerMessage = 32

	defaultDispatchPublishConfirm = true
	defaultDispatchCapGateMsgs    = 2000
	dispatchCapGateTTL            = 250 * time.Millisecond
)

type dispatchMetrics struct {
	crossings       *prometheus.CounterVec
	backpressure    *prometheus.CounterVec
	shardFailed     prometheus.Counter
	poisonWindow    *prometheus.CounterVec
	orphanAxis      prometheus.Counter
	publishedBytes  *prometheus.CounterVec
	boundaryOverlap *prometheus.CounterVec
}

func (m dispatchMetrics) ThresholdCrossed(biasClass string, n int) {
	m.crossings.WithLabelValues(biasClass).Add(float64(n))
}

func (m dispatchMetrics) Backpressured(reason string) {
	m.backpressure.WithLabelValues(reason).Inc()
}

func (m dispatchMetrics) ShardFailed() {
	m.shardFailed.Inc()
}

func (m dispatchMetrics) PoisonWindow(source string, dropped int) {
	m.poisonWindow.WithLabelValues(source).Add(float64(dropped))
}

func (m dispatchMetrics) OrphanAxis(n int) {
	m.orphanAxis.Add(float64(n))
}

func (m dispatchMetrics) PublishedBytes(source, windowMode string, bytes int) {
	m.publishedBytes.WithLabelValues(source, windowMode).Add(float64(bytes))
}

func (m dispatchMetrics) BoundaryOverlap(source string, sigs int) {
	m.boundaryOverlap.WithLabelValues(source).Add(float64(sigs))
}

func scheduleDispatchCmd() *cobra.Command {
	var pgURL, amqpURL string
	var attackParamsSource, attackParamsConfig string
	var concurrency, claimBatch, bandSize, maxRounds, capGateMsgs int
	var jobsPerMessage, batchTargetMs int
	var publishConfirm bool
	var lease, pollInterval, minPollInterval time.Duration
	cmd := &cobra.Command{
		Use:   "schedule-dispatch",
		Short: "Dispatch bn.pending_schedule axes straight to attack.scheduled (replaces the drain + outbox-relay)",
		RunE: func(cmd *cobra.Command, _ []string) error {
			pg, err := requireConn(pgURL, "BN_PG_URL", "--pg-url")
			if err != nil {
				return err
			}
			aq, err := requireConn(amqpURL, "BN_AMQP_URL", "--amqp-url")
			if err != nil {
				return err
			}
			if concurrency, err = intFlagOrEnv(cmd, "concurrency", "BN_SCHEDULE_CONCURRENCY", concurrency); err != nil {
				return err
			}
			if claimBatch, err = intFlagOrEnv(cmd, "claim-batch", "BN_SCHEDULE_CLAIM_BATCH", claimBatch); err != nil {
				return err
			}
			if bandSize, err = intFlagOrEnv(cmd, "band-size", "BN_SCHEDULE_BATCH", bandSize); err != nil {
				return err
			}
			if lease, err = durFlagOrEnv(cmd, "lease", "BN_SCHEDULE_LEASE", lease); err != nil {
				return err
			}
			if minPollInterval, err = durFlagOrEnv(cmd, "min-poll-interval", "BN_SCHEDULE_MIN_POLL_INTERVAL", minPollInterval); err != nil {
				return err
			}
			if publishConfirm, err = boolFlagOrEnv(cmd, "publish-confirm", "BN_SCHEDULE_PUBLISH_CONFIRM", publishConfirm); err != nil {
				return err
			}
			if capGateMsgs, err = intFlagOrEnv(cmd, "cap-gate-msgs", "BN_SCHEDULE_CAP_GATE_MSGS", capGateMsgs); err != nil {
				return err
			}
			if capGateMsgs < 1 {
				return fmt.Errorf("--cap-gate-msgs must be >= 1, got %d", capGateMsgs)
			}
			if err := applyLiveSlideCaps(); err != nil {
				return err
			}
			if jobsPerMessage, err = intFlagOrEnv(cmd, "jobs-per-message", "BN_SCHEDULE_JOBS_PER_MESSAGE", jobsPerMessage); err != nil {
				return err
			}
			if batchTargetMs, err = intFlagOrEnv(cmd, "batch-target-ms", "BN_SCHEDULE_BATCH_TARGET_MS", batchTargetMs); err != nil {
				return err
			}
			if batchTargetMs == 0 {
				batchTargetMs = pgstore.LiveSlideJobTargetMs()
			}
			cfg := dispatch.Config{
				ClaimBatch: claimBatch, BandSize: bandSize, Lease: lease, MaxRounds: maxRounds,
				PollInterval: pollInterval, MinPollInterval: minPollInterval,
				JobsPerMessage: jobsPerMessage,
				BatchBudgetUs:  int64(batchTargetMs) * 1000,
				MaxJobBytes:    brokerpolicy.MinPerShardCapBytes,
			}
			if concurrency < 1 {
				return fmt.Errorf("--concurrency must be >= 1, got %d", concurrency)
			}

			ctx, stop := signal.NotifyContext(cmd.Context(), syscall.SIGINT, syscall.SIGTERM)
			defer stop()
			log := telemetry.NewLogger(slog.LevelInfo)
			if concurrency > pgstore.PendingScheduleShardModulus {
				log.Warn("--concurrency exceeds the pending_schedule shard count; the extra goroutines idle each sweep — scale via BN_SCHEDULE_DISPATCH_REPLICAS instead",
					"concurrency", concurrency, "shards", pgstore.PendingScheduleShardModulus)
			}

			if err := pgmig.RequireCurrent(ctx, pg); err != nil {
				return err
			}
			hostname, err := os.Hostname()
			if err != nil {
				return fmt.Errorf("read hostname: %w", err)
			}
			reg := telemetry.NewRegistry()
			wrappedReg := prometheus.WrapRegistererWith(
				telemetry.ProcessLabels("schedule-dispatch", buildRevision(), hostname), reg)
			crossCounter := prometheus.NewCounterVec(
				prometheus.CounterOpts{Name: "bn_threshold_cross_total", Help: "Attack-param cells newly crossed by the dispatcher, by bias class."},
				[]string{"bias_class"})
			wrappedReg.MustRegister(crossCounter)
			backpressureCounter := prometheus.NewCounterVec(
				prometheus.CounterOpts{Name: "bn_schedule_dispatch_backpressure_total",
					Help: "Dispatch rounds backpressured by a saturated attack.scheduled feed, by reason " +
						"(full=capacity gate blocked every feed shard before the signature read; nack=broker nacked a publish)."},
				[]string{"reason"})
			wrappedReg.MustRegister(backpressureCounter)
			shardFailedCounter := prometheus.NewCounter(
				prometheus.CounterOpts{Name: "bn_schedule_dispatch_shard_failed_total",
					Help: "Per-shard dispatches isolated after an error (a config-fatal LoadDispatchAxes error — " +
						"missing bn.sources orientation or the H2 cutover cursor gap — a claim timeout, or a transient " +
						"store fault): the sweep skipped that shard and continued the others. An axis with no bn.pubkeys " +
						"row is NOT counted here — it is an orphan, see bn_schedule_dispatch_orphan_axis_total. " +
						"Persistently non-zero ⇒ a stuck fault needing repair."})
			wrappedReg.MustRegister(shardFailedCounter)
			poisonWindowCounter := prometheus.NewCounterVec(
				prometheus.CounterOpts{Name: "bn_schedule_dispatch_poison_window_total",
					Help: "Count of stale WINDOWS skipped (by source) because their fetched slide pool was shorter " +
						"than the window's signature_count (a signature deleted after scheduling). The dispatcher drops " +
						"only the stale windows — keeping the buildable siblings, NOT failing the whole shard — and the " +
						"cursor advances past them so they self-clear. Non-zero ⇒ a small self-healing coverage gap; " +
						"sustained ⇒ a source dropping signatures under live schedules."},
				[]string{"source"})
			wrappedReg.MustRegister(poisonWindowCounter)
			orphanAxisCounter := prometheus.NewCounter(
				prometheus.CounterOpts{Name: "bn_schedule_dispatch_orphan_axis_total",
					Help: "Orphaned axes deleted by the dispatcher (a pending_schedule row whose key_id has a " +
						"bn.keys row but no bn.pubkeys row — the keyCache-crash artifact): the poison axis is removed " +
						"(each logged for recovery) and the batch's good siblings still dispatch, instead of wedging the " +
						"shard. Non-zero ⇒ the upstream ingest keyCache durability bug is still producing orphans."})
			wrappedReg.MustRegister(orphanAxisCounter)
			publishedBytesCounter := prometheus.NewCounterVec(
				prometheus.CounterOpts{Name: "bn_schedule_dispatch_published_bytes_total",
					Help: "Marshaled AttackJob bytes published to attack.scheduled, by source and window_mode " +
						"(none/tile/step/slide; mixed once a shared-pool job bundles several cells' modes). Counted " +
						"per JOB (proto.Size), not per envelope — PackJobs bundles jobs of different sources/modes " +
						"into one message. The fleet-feed volume baseline the shared-pool dedup is measured against: " +
						"total windowed bytes/source (tile+step+slide+mixed) drop ~C→1 once per-cell embedding is deduped."},
				[]string{"source", "window_mode"})
			wrappedReg.MustRegister(publishedBytesCounter)
			boundaryOverlapCounter := prometheus.NewCounterVec(
				prometheus.CounterOpts{Name: "bn_schedule_dispatch_boundary_overlap_sigs_total",
					Help: "Signatures RE-EMBEDDED across shared-pool chunk boundaries, by source. When a " +
						"(key, source)'s bundled cells exceed a job cap they split into multiple chunks, and consecutive " +
						"chunks' union pools can overlap by up to MaxN−1 signatures — the accepted high-N/disparate-N " +
						"residual of the C→1 dedup, NOT a coverage change. Watch it stays a small fraction (~0.3–1.4%) " +
						"of published windowed signatures; a spike means disparate-N bundles are realising C→~1.1, not C→1."},
				[]string{"source"})
			wrappedReg.MustRegister(boundaryOverlapCounter)

			pool, err := pgpool.NewWithMaxConns(ctx, pg, int32(concurrency+dispatchPoolReserve))
			if err != nil {
				return fmt.Errorf("connect postgres: %w", err)
			}
			defer pool.Close()
			telemetry.StartPGPoolGauges(ctx, wrappedReg, pool)
			pgs := pgstore.New(pool)

			if err := applyAttackParamsSource(ctx, pgs, log, attackParamsSource, attackParamsConfig); err != nil {
				return err
			}
			if err := pgs.RefreshTargeting(ctx); err != nil {
				return fmt.Errorf("initial targeting refresh: %w", err)
			}
			targetingListener, err := pgs.ListenTargeting(ctx, log)
			if err != nil {
				return fmt.Errorf("listen attack_targeting: %w", err)
			}
			defer targetingListener.Close()
			go func() {
				if err := targetingRefreshLoop(ctx, pgs, targetingListener, pollInterval, log); err != nil &&
					!errors.Is(err, context.Canceled) {
					log.Error("targeting refresh loop stopped", "err", err)
				}
			}()

			scheduleListener, err := pgs.ListenSchedule(ctx, log)
			if err != nil {
				return fmt.Errorf("listen schedule: %w", err)
			}
			defer scheduleListener.Close()

			nShards, err := schedqueue.Shards()
			if err != nil {
				return err
			}
			feedShards := schedqueue.AllShardQueues(schedqueue.ScheduledBase, nShards)
			if publishConfirm {
				log.Info("dispatcher publishing with per-batch confirms + capacity gate (backpressure BEFORE the reject-publish cap)",
					"cap_gate_msgs", capGateMsgs)
			} else {
				log.Warn("dispatcher publishing FIRE-AND-FORGET (no confirms) — backpressure via the capacity gate only",
					"cap_gate_msgs", capGateMsgs)
			}
			slog.SetDefault(log)
			publishers := make([]dispatch.Publisher, concurrency)
			conns := make([]*amqp.Conn, concurrency)
			for w := 0; w < concurrency; w++ {
				dialFn := amqp.Dial
				if !publishConfirm {
					dialFn = amqp.DialNoConfirm
				}
				c, err := dialFn(aq)
				if err != nil {
					return fmt.Errorf("dial amqp (sweep publisher %d): %w", w, err)
				}
				defer c.Close()
				conns[w] = c
				for _, q := range feedShards {
					if err := c.DeclareQueue(q); err != nil {
						return err
					}
				}
				gate, err := dispatch.NewCapGate(c.QueueDepth, capGateMsgs, dispatchCapGateTTL)
				if err != nil {
					return fmt.Errorf("cap gate (sweep publisher %d): %w", w, err)
				}
				rr := schedqueue.NewRoundRobin(schedqueue.ScheduledBase, nShards, w)
				pub, err := dispatch.NewShardPublisher(rr.Next, nShards, gate, c.PublishBatch)
				if err != nil {
					return fmt.Errorf("shard publisher (sweep publisher %d): %w", w, err)
				}
				publishers[w] = pub
			}

			ctx, stopFatalWatch, amqpFatal := amqp.WatchFatal(ctx, conns...)
			defer stopFatalWatch()
			connStates := make([]telemetry.ConnState, len(conns))
			for i, c := range conns {
				connStates[i] = c
			}
			telemetry.StartAMQPGauges(ctx, wrappedReg, connStates...)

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

			worker, err := dispatch.NewWorker(pgs, publishers, scheduleListener,
				dispatchMetrics{crossings: crossCounter, backpressure: backpressureCounter, shardFailed: shardFailedCounter, poisonWindow: poisonWindowCounter, orphanAxis: orphanAxisCounter, publishedBytes: publishedBytesCounter, boundaryOverlap: boundaryOverlapCounter}, cfg, log)
			if err != nil {
				return err
			}
			log.Info("schedule dispatcher started", "queue", schedqueue.ScheduledBase, "shards", nShards,
				"concurrency", concurrency, "claim_batch", claimBatch, "band_size", bandSize, "lease", lease)
			if err := worker.Run(ctx); err != nil && !errors.Is(err, context.Canceled) {
				return fmt.Errorf("schedule dispatcher run: %w", err)
			}
			if ferr := amqpFatal(); ferr != nil {
				return fmt.Errorf("amqp: terminal broker error: %w", ferr)
			}
			return nil
		},
	}
	cmd.Flags().StringVar(&pgURL, "pg-url", "", "PostgreSQL connection URL (or set BN_PG_URL)")
	cmd.Flags().StringVar(&amqpURL, "amqp-url", "", "RabbitMQ AMQP URL (or set BN_AMQP_URL)")
	cmd.Flags().StringVar(&attackParamsSource, "attack-params-source", "",
		"scheduler source: config | tuned | off (or set BN_ATTACK_PARAMS_SOURCE)")
	cmd.Flags().StringVar(&attackParamsConfig, "attack-params-config", "",
		"attack-params config path for --attack-params-source=config (or set BN_ATTACK_PARAMS_CONFIG)")
	cmd.Flags().IntVar(&concurrency, "concurrency", defaultDispatchConcurrency,
		"work-stealing sweep goroutines per replica, each on its own AMQP connection — parallelises the "+
			"fleet feed. Sizes the PG pool to this+reserve; co-budget with BN_SCHEDULE_DISPATCH_REPLICAS "+
			"against PG_MAX_CONNECTIONS (or set BN_SCHEDULE_CONCURRENCY)")
	cmd.Flags().IntVar(&claimBatch, "claim-batch", defaultDispatchClaimBatch,
		"axes leased per claim cycle — amortises the fetch/publish/advance round-trips across K axes (or set BN_SCHEDULE_CLAIM_BATCH)")
	cmd.Flags().IntVar(&bandSize, "band-size", defaultDispatchBandSize,
		"ordinals per window batch — bounds a mega-key's per-visit memory (or set BN_SCHEDULE_BATCH)")
	cmd.Flags().DurationVar(&lease, "lease", defaultDispatchLease,
		"claim lease; MUST exceed the worst-case claim→advance latency or a duplicate batch can escape the cursor (or set BN_SCHEDULE_LEASE)")
	cmd.Flags().IntVar(&maxRounds, "max-rounds", defaultDispatchMaxRounds,
		"bounded window batches per axis-visit before a mega-key yields its lease back to the pass")
	cmd.Flags().DurationVar(&pollInterval, "poll-interval", time.Second,
		"re-sweep cadence when the schedule doorbell is quiet (the idle fallback)")
	cmd.Flags().DurationVar(&minPollInterval, "min-poll-interval", 100*time.Millisecond,
		"minimum interval between sweep starts — the debounce floor that stops a continuously-armed "+
			"pending-schedule doorbell (an ingest flood) from spinning empty sweeps; must be <= --poll-interval (or set BN_SCHEDULE_MIN_POLL_INTERVAL)")
	cmd.Flags().BoolVar(&publishConfirm, "publish-confirm", defaultDispatchPublishConfirm,
		"wait per-batch publisher confirms on attack.scheduled — a shard-filled-during-build backstop; "+
			"the --cap-gate-msgs capacity gate is the primary backpressure in BOTH modes. false = "+
			"fire-and-forget for throughput, backpressured by the cap-gate alone (or set BN_SCHEDULE_PUBLISH_CONFIRM)")
	cmd.Flags().IntVar(&capGateMsgs, "cap-gate-msgs", defaultDispatchCapGateMsgs,
		"reserve a feed shard for a batch only while its ready backlog is at or below this many messages, "+
			"so a round backpressures before the shard reaches its reject-publish cap — applied in BOTH "+
			"confirm and fire-and-forget modes (or set BN_SCHEDULE_CAP_GATE_MSGS)")
	cmd.Flags().IntVar(&jobsPerMessage, "jobs-per-message", defaultDispatchJobsPerMessage,
		"jobs bundled per attack.scheduled message (AttackJobBatch) — the worker amortizes its "+
			"confirm+ack across the batch (or set BN_SCHEDULE_JOBS_PER_MESSAGE)")
	cmd.Flags().IntVar(&batchTargetMs, "batch-target-ms", 0,
		"cumulative reduction-time budget (ms) per batch; 0 = the live-slide job target "+
			"(BN_LIVE_SLIDE_JOB_TARGET_MS) so a batch is at most one job's worth of compute (or set BN_SCHEDULE_BATCH_TARGET_MS)")
	return cmd
}

func intFlagOrEnv(cmd *cobra.Command, flag, env string, cur int) (int, error) {
	if cmd.Flags().Changed(flag) {
		return cur, nil
	}
	if v, ok := os.LookupEnv(env); ok {
		n, err := strconv.Atoi(v)
		if err != nil {
			return 0, fmt.Errorf("%s %q: %w", env, v, err)
		}
		return n, nil
	}
	return cur, nil
}

func boolFlagOrEnv(cmd *cobra.Command, flag, env string, cur bool) (bool, error) {
	if cmd.Flags().Changed(flag) {
		return cur, nil
	}
	if v, ok := os.LookupEnv(env); ok {
		b, err := strconv.ParseBool(v)
		if err != nil {
			return false, fmt.Errorf("%s %q: %w", env, v, err)
		}
		return b, nil
	}
	return cur, nil
}

func durFlagOrEnv(cmd *cobra.Command, flag, env string, cur time.Duration) (time.Duration, error) {
	if cmd.Flags().Changed(flag) {
		return cur, nil
	}
	if v, ok := os.LookupEnv(env); ok {
		d, err := time.ParseDuration(v)
		if err != nil {
			return 0, fmt.Errorf("%s %q: %w", env, v, err)
		}
		return d, nil
	}
	return cur, nil
}
