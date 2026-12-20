package main

import (
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/spf13/cobra"

	"bn/internal/maintenance"
	pgmig "bn/internal/migrations/pg"
	"bn/internal/pgpool"
	"bn/internal/telemetry"
)

func maintenanceCmd() *cobra.Command {
	var pgURL string
	var interval time.Duration
	cmd := &cobra.Command{
		Use:   "maintenance",
		Short: "Dedicated VACUUM loop keeping the hot queue tables small (decoupled from autovacuum)",
		RunE: func(cmd *cobra.Command, _ []string) error {
			pg, err := requireConn(pgURL, "BN_PG_URL", "--pg-url")
			if err != nil {
				return err
			}
			interval, err := resolveMaintenanceInterval(cmd, interval)
			if err != nil {
				return err
			}
			ctx, stop := signal.NotifyContext(cmd.Context(), syscall.SIGINT, syscall.SIGTERM)
			defer stop()
			log := telemetry.NewLogger(slog.LevelInfo)

			if err := pgmig.RequireCurrent(ctx, pg); err != nil {
				return err
			}
			pool, err := pgpool.NewWithMaxConns(ctx, pg, maintenance.PoolConns)
			if err != nil {
				return fmt.Errorf("connect postgres: %w", err)
			}
			defer pool.Close()
			if err := maintenance.ValidateTables(ctx, pool); err != nil {
				return err
			}

			hostname, err := os.Hostname()
			if err != nil {
				return fmt.Errorf("read hostname: %w", err)
			}
			reg := telemetry.NewRegistry()
			wrappedReg := prometheus.WrapRegistererWith(
				telemetry.ProcessLabels("maintenance", buildRevision(), hostname), reg)
			m := maintenance.NewMetrics(wrappedReg)
			telemetry.StartPGPoolGauges(ctx, wrappedReg, pool)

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

			go maintenance.RunTableStatsLoop(ctx, pool, maintenance.TableStatsInterval, m, log)

			log.Info("maintenance vacuum loop started",
				"interval", interval, "tables", maintenance.Tables, "dead_threshold", maintenance.VacuumThreshold,
				"table_stats_interval", maintenance.TableStatsInterval)
			maintenance.RunLoop(ctx, pool, interval, m, log)
			return nil
		},
	}
	cmd.Flags().StringVar(&pgURL, "pg-url", "", "PostgreSQL connection URL (or set BN_PG_URL)")
	cmd.Flags().DurationVar(&interval, "vacuum-interval", maintenance.DefaultInterval,
		"cadence between VACUUM sweeps of the hot queue tables (or set BN_MAINTENANCE_VACUUM_INTERVAL)")
	return cmd
}

func resolveMaintenanceInterval(cmd *cobra.Command, flagVal time.Duration) (time.Duration, error) {
	v := flagVal
	if !cmd.Flags().Changed("vacuum-interval") {
		if env, ok := os.LookupEnv("BN_MAINTENANCE_VACUUM_INTERVAL"); ok {
			parsed, err := time.ParseDuration(env)
			if err != nil {
				return 0, fmt.Errorf("BN_MAINTENANCE_VACUUM_INTERVAL %q: %w", env, err)
			}
			v = parsed
		}
	}
	if v <= 0 {
		return 0, fmt.Errorf("maintenance vacuum interval must be > 0, got %s", v)
	}
	return v, nil
}
