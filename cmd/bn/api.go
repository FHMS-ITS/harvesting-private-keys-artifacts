package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/spf13/cobra"
	"google.golang.org/grpc"
	"google.golang.org/grpc/health"
	healthgrpc "google.golang.org/grpc/health/grpc_health_v1"

	"bn/internal/amqp"
	"bn/internal/cache"
	"bn/internal/ingest/server"
	pgmig "bn/internal/migrations/pg"
	"bn/internal/pgstore"
	"bn/internal/schedqueue"
	"bn/internal/telemetry"
	v1 "bn/schemas/gen/go/biased_nonces/v1"
)

const maxIngestMsgBytes = 64 << 20

func apiCmd() *cobra.Command {
	var pgURL, amqpURL, grpcAddr string
	var refreshInterval time.Duration
	cmd := &cobra.Command{
		Use:   "api",
		Short: "Run the gRPC ingest API",
		RunE: func(cmd *cobra.Command, _ []string) error {
			pg, err := requireConn(pgURL, "BN_PG_URL", "--pg-url")
			if err != nil {
				return err
			}
			aq, err := requireConn(amqpURL, "BN_AMQP_URL", "--amqp-url")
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
				telemetry.ProcessLabels("api", buildRevision(), hostname),
				reg,
			)
			metrics := server.NewMetrics(wrappedReg)

			pool, err := newPgPool(ctx, pg)
			if err != nil {
				return fmt.Errorf("connect postgres: %w", err)
			}
			defer pool.Close()
			telemetry.StartPGPoolGauges(ctx, wrappedReg, pool)

			sources := cache.NewSources(pgstore.New(pool).LoadSources)
			if err := sources.Refresh(ctx); err != nil {
				return fmt.Errorf("initial sources refresh: %w", err)
			}

			slog.SetDefault(log)
			conn, err := amqp.Dial(aq)
			if err != nil {
				return err
			}
			defer conn.Close()
			nShards, err := schedqueue.IngestShards()
			if err != nil {
				return err
			}
			for _, q := range schedqueue.AllShardQueues(schedqueue.IngestBase, nShards) {
				if err := conn.DeclareQueue(q); err != nil {
					return err
				}
			}
			ctx, stopFatalWatch, amqpFatal := amqp.WatchFatal(ctx, conn)
			defer stopFatalWatch()
			telemetry.StartAMQPGauges(ctx, wrappedReg, conn)

			gs := grpc.NewServer(
				grpc.MaxRecvMsgSize(maxIngestMsgBytes),
				grpc.UnaryInterceptor(metrics.UnaryInterceptor()),
				grpc.StreamInterceptor(metrics.StreamInterceptor()),
			)
			v1.RegisterIngestServiceServer(gs, server.New(conn, schedqueue.IngestBase, nShards, sources, metrics))
			healthSrv := health.NewServer()
			healthgrpc.RegisterHealthServer(gs, healthSrv)
			healthSrv.SetServingStatus("", healthgrpc.HealthCheckResponse_SERVING)

			lis, err := net.Listen("tcp", grpcAddr)
			if err != nil {
				return fmt.Errorf("listen %s: %w", grpcAddr, err)
			}
			go refreshSources(ctx, log, sources, refreshInterval)
			go func() {
				<-ctx.Done()
				gs.GracefulStop()
			}()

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

			log.Info("ingest api listening", "addr", grpcAddr)
			if err := gs.Serve(lis); err != nil && !errors.Is(err, grpc.ErrServerStopped) {
				return fmt.Errorf("serve grpc: %w", err)
			}
			if ferr := amqpFatal(); ferr != nil {
				return fmt.Errorf("amqp: terminal broker error: %w", ferr)
			}
			return nil
		},
	}
	cmd.Flags().StringVar(&pgURL, "pg-url", "", "PostgreSQL connection URL (or set BN_PG_URL)")
	cmd.Flags().StringVar(&amqpURL, "amqp-url", "", "RabbitMQ AMQP URL (or set BN_AMQP_URL)")
	cmd.Flags().StringVar(&grpcAddr, "grpc-addr", ":50051", "gRPC listen address")
	cmd.Flags().DurationVar(&refreshInterval, "sources-refresh-interval", 30*time.Second,
		"bn.sources cache refresh interval")
	return cmd
}

func refreshSources(ctx context.Context, log *slog.Logger, sources *cache.Sources, interval time.Duration) {
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			if err := sources.Refresh(ctx); err != nil {
				log.Warn("sources cache refresh failed", "err", err)
			}
		}
	}
}
