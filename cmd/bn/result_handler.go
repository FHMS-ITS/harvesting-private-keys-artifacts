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
	"bn/internal/chstore"
	pgmig "bn/internal/migrations/pg"
	"bn/internal/pgstore"
	"bn/internal/result/handler"
	"bn/internal/schedqueue"
	"bn/internal/telemetry"
)

const defaultResultBatchSize = 512

const defaultResultBatchTimeout = 100 * time.Millisecond

func resultHandlerCmd() *cobra.Command {
	var pgURL, amqpURL, chURL string
	var batchSize int
	var batchTimeout time.Duration
	cmd := &cobra.Command{
		Use:   "result-handler",
		Short: "Consume attack.result, persist attempts and transition broken keys",
		RunE: func(cmd *cobra.Command, _ []string) error {
			pg, err := requireConn(pgURL, "BN_PG_URL", "--pg-url")
			if err != nil {
				return err
			}
			aq, err := requireConn(amqpURL, "BN_AMQP_URL", "--amqp-url")
			if err != nil {
				return err
			}
			ch, err := requireConn(chURL, "BN_CH_URL", "--ch-url")
			if err != nil {
				return err
			}
			batchSize, err := resolveResultBatchSize(cmd, batchSize)
			if err != nil {
				return err
			}
			batchTimeout, err := resolveResultBatchTimeout(cmd, batchTimeout)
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
				telemetry.ProcessLabels("result-handler", buildRevision(), hostname),
				reg,
			)
			metrics := handler.NewMetrics(wrappedReg)

			pool, err := newPgPool(ctx, pg)
			if err != nil {
				return fmt.Errorf("connect postgres: %w", err)
			}
			defer pool.Close()
			telemetry.StartPGPoolGauges(ctx, wrappedReg, pool)
			pgs := pgstore.New(pool)

			chs, err := chstore.Open(ch)
			if err != nil {
				return fmt.Errorf("connect clickhouse: %w", err)
			}
			defer chs.Close()
			if err := chs.Ping(ctx); err != nil {
				return fmt.Errorf("clickhouse unreachable at startup: %w", err)
			}

			slog.SetDefault(log)
			conn, err := amqp.Dial(aq)
			if err != nil {
				return err
			}
			defer conn.Close()
			nShards, err := schedqueue.Shards()
			if err != nil {
				return err
			}
			resultShards := schedqueue.AllShardQueues(schedqueue.ResultBase, nShards)
			for _, q := range resultShards {
				if err := conn.DeclareQueue(q); err != nil {
					return err
				}
			}
			if err := conn.Qos(schedqueue.PerShardPrefetch(batchSize, nShards)); err != nil {
				return err
			}
			deliveries, err := conn.ConsumeShards(resultShards)
			if err != nil {
				return err
			}
			ctx, stopFatalWatch, amqpFatal := amqp.WatchFatal(ctx, conn)
			defer stopFatalWatch()
			telemetry.StartAMQPGauges(ctx, wrappedReg, conn)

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

			log.Info("result handler consuming", "queue", schedqueue.ResultBase,
				"shards", nShards, "batch_size", batchSize, "batch_timeout", batchTimeout)
			h := handler.New(pgs, chs, log, metrics, batchSize, batchTimeout)
			if err := h.Run(ctx, handler.Adapt(ctx, deliveries)); err != nil &&
				!errors.Is(err, context.Canceled) {
				return fmt.Errorf("handler run: %w", err)
			}
			if ferr := amqpFatal(); ferr != nil {
				return fmt.Errorf("amqp: terminal broker error: %w", ferr)
			}
			return nil
		},
	}
	cmd.Flags().StringVar(&pgURL, "pg-url", "", "PostgreSQL connection URL (or set BN_PG_URL)")
	cmd.Flags().StringVar(&amqpURL, "amqp-url", "", "RabbitMQ AMQP URL (or set BN_AMQP_URL)")
	cmd.Flags().StringVar(&chURL, "ch-url", "", "ClickHouse connection URL for the attempts ledger, every outcome (or set BN_CH_URL)")
	cmd.Flags().IntVar(&batchSize, "result-batch-size", defaultResultBatchSize,
		"attack.result deliveries settled per Postgres transaction, and the AMQP "+
			"prefetch (or set BN_RESULT_BATCH_SIZE)")
	cmd.Flags().DurationVar(&batchTimeout, "result-batch-timeout", defaultResultBatchTimeout,
		"flush a partial result batch after this long with no new delivery "+
			"(or set BN_RESULT_BATCH_TIMEOUT)")
	return cmd
}

func resolveResultBatchSize(cmd *cobra.Command, flagVal int) (int, error) {
	v := flagVal
	if !cmd.Flags().Changed("result-batch-size") {
		if env, ok := os.LookupEnv("BN_RESULT_BATCH_SIZE"); ok {
			parsed, err := strconv.Atoi(env)
			if err != nil {
				return 0, fmt.Errorf("BN_RESULT_BATCH_SIZE %q: %w", env, err)
			}
			v = parsed
		}
	}
	if v < 1 {
		return 0, fmt.Errorf("result batch size must be >= 1, got %d", v)
	}
	return v, nil
}

func resolveResultBatchTimeout(cmd *cobra.Command, flagVal time.Duration) (time.Duration, error) {
	v := flagVal
	if !cmd.Flags().Changed("result-batch-timeout") {
		if env, ok := os.LookupEnv("BN_RESULT_BATCH_TIMEOUT"); ok {
			parsed, err := time.ParseDuration(env)
			if err != nil {
				return 0, fmt.Errorf("BN_RESULT_BATCH_TIMEOUT %q: %w", env, err)
			}
			v = parsed
		}
	}
	if v <= 0 {
		return 0, fmt.Errorf("result batch timeout must be > 0, got %s", v)
	}
	return v, nil
}
