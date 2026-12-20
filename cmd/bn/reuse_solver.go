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
	"golang.org/x/sync/errgroup"

	pgmig "bn/internal/migrations/pg"
	"bn/internal/pgpool"
	"bn/internal/pgstore"
	"bn/internal/reuse"
	"bn/internal/telemetry"
	v1 "bn/schemas/gen/go/biased_nonces/v1"
)

func reuseSolverCmd() *cobra.Command {
	var pgURL string
	var concurrency int
	var pollInterval time.Duration
	var maxPollInterval time.Duration
	var componentDeadline time.Duration
	var maxCycleEdges int
	var maxSolves int64
	var logThreshold int
	cmd := &cobra.Command{
		Use:   "reuse-solver",
		Short: "Background solver for oversized reuse components (Axis A): recover the seedless-cycle-cap backlog off the hot path",
		RunE: func(cmd *cobra.Command, _ []string) error {
			pg, err := requireConn(pgURL, "BN_PG_URL", "--pg-url")
			if err != nil {
				return err
			}
			conc, err := resolveIntConfig(cmd, "concurrency", "BN_REUSE_SOLVER_CONCURRENCY", concurrency)
			if err != nil {
				return err
			}
			edges, err := resolveIntConfig(cmd, "max-cycle-edges", "BN_REUSE_SOLVER_MAX_CYCLE_EDGES", maxCycleEdges)
			if err != nil {
				return err
			}
			solves, err := resolveInt64Config(cmd, "max-solves", "BN_REUSE_SOLVER_MAX_SOLVES", maxSolves)
			if err != nil {
				return err
			}
			poll, err := resolveDurationConfig(cmd, "poll-interval", "BN_REUSE_SOLVER_POLL_INTERVAL", pollInterval)
			if err != nil {
				return err
			}
			maxPoll, err := resolveDurationConfig(cmd, "max-poll-interval", "BN_REUSE_SOLVER_MAX_POLL_INTERVAL", maxPollInterval)
			if err != nil {
				return err
			}
			deadline, err := resolveDurationConfig(cmd, "component-deadline", "BN_REUSE_SOLVER_COMPONENT_DEADLINE", componentDeadline)
			if err != nil {
				return err
			}
			thresh, err := resolveIntConfig(cmd, "log-threshold", "BN_REUSE_SOLVER_LOG_THRESHOLD", logThreshold)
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
				telemetry.ProcessLabels("reuse-solver", buildRevision(), hostname), reg)
			transitions := prometheus.NewCounterVec(prometheus.CounterOpts{
				Name: "bn_keys_status_transition_total",
				Help: "bn.keys.status transitions actually applied, by from/to.",
			}, []string{"from", "to"})
			stuck := prometheus.NewCounterVec(prometheus.CounterOpts{
				Name: "bn_reuse_solver_stuck_components_total",
				Help: "Reuse components the background solver left STUCK over its budget, per curve (a sustained non-zero increase is a binding alert: those keys stay unrecovered until a larger budget or new data cracks them).",
			}, []string{"curve"})
			errs := prometheus.NewCounterVec(prometheus.CounterOpts{
				Name: "bn_reuse_solver_component_errors_total",
				Help: "Reuse components whose walk/solve/apply ERRORED (aborts before any write ⇒ a missing, never wrong, result). A sustained non-zero rate is an alert: a deterministic per-component error would otherwise loop silently every pass.",
			}, []string{"curve"})
			wrappedReg.MustRegister(transitions, stuck, errs)

			pool, err := pgpool.NewWithMaxConns(ctx, pg, int32(conc)+2)
			if err != nil {
				return fmt.Errorf("connect postgres: %w", err)
			}
			defer pool.Close()
			telemetry.StartPGPoolGauges(ctx, wrappedReg, pool)
			pgs := pgstore.New(pool)

			budget := reuse.SeedBudget{MaxCycleEdges: edges, MaxSolves: solves}
			solver, err := reuse.NewReuseSolverWorker(pgs, reuseSolverMetrics{transitions: transitions, stuck: stuck, errs: errs},
				budget, deadline, conc, poll, maxPoll, thresh, log)
			if err != nil {
				return err
			}

			metricsAddr, err := resolveMetricsAddr(cmd)
			if err != nil {
				return err
			}
			g, gctx := errgroup.WithContext(ctx)
			if metricsAddr != "" {
				g.Go(func() error {
					if err := telemetry.ListenAndServe(gctx, metricsAddr, reg); err != nil {
						return fmt.Errorf("metrics listener: %w", err)
					}
					return nil
				})
				log.Info("metrics listener started", "addr", metricsAddr)
			}
			log.Info("reuse solver started", "concurrency", conc, "poll_interval", poll,
				"max_poll_interval", maxPoll, "component_deadline", deadline, "max_cycle_edges", edges,
				"max_solves", solves, "log_threshold", thresh)
			g.Go(func() error {
				if err := solver.Run(gctx); err != nil && !errors.Is(err, context.Canceled) {
					return err
				}
				return nil
			})
			if err := g.Wait(); err != nil && !errors.Is(err, context.Canceled) {
				return err
			}
			return nil
		},
	}
	cmd.Flags().StringVar(&pgURL, "pg-url", "", "PostgreSQL DSN (or BN_PG_URL)")
	cmd.Flags().IntVar(&concurrency, "concurrency", 4, "across-component solve concurrency (or BN_REUSE_SOLVER_CONCURRENCY)")
	cmd.Flags().DurationVar(&pollInterval, "poll-interval", 5*time.Minute, "MIN re-scan interval, used while passes recover keys (or BN_REUSE_SOLVER_POLL_INTERVAL)")
	cmd.Flags().DurationVar(&maxPollInterval, "max-poll-interval", time.Hour, "MAX re-scan interval; idle passes back off exponentially toward this so the steady-state re-walk of unrecoverable components is rare (or BN_REUSE_SOLVER_MAX_POLL_INTERVAL)")
	cmd.Flags().DurationVar(&componentDeadline, "component-deadline", 24*time.Hour, "per-component wall-clock ceiling for the sign search (or BN_REUSE_SOLVER_COMPONENT_DEADLINE)")
	cmd.Flags().IntVar(&maxCycleEdges, "max-cycle-edges", 28, "seed-cycle length ceiling (2^(L-1) solves per cycle) (or BN_REUSE_SOLVER_MAX_CYCLE_EDGES)")
	cmd.Flags().Int64Var(&maxSolves, "max-solves", 0, "total sign-solve ceiling per component, 0 = unbounded (or BN_REUSE_SOLVER_MAX_SOLVES)")
	cmd.Flags().IntVar(&logThreshold, "log-threshold", 1000, "log per-component load/solve only for components with >= this many keys (the giants); aborts + the per-pass summary always log (or BN_REUSE_SOLVER_LOG_THRESHOLD)")
	return cmd
}

type reuseSolverMetrics struct {
	transitions *prometheus.CounterVec
	stuck       *prometheus.CounterVec
	errs        *prometheus.CounterVec
}

func (r reuseSolverMetrics) ReuseSolverKeysRecovered(cause pgstore.RecoveryCause, n int) {
	switch cause {
	case pgstore.CauseSharedNonce:
		r.transitions.WithLabelValues("active", "broken_sharednonce").Add(float64(n))
	case pgstore.CauseDupNonce:
		r.transitions.WithLabelValues("active", "broken_dupnonce").Add(float64(n))
	}
}

func (r reuseSolverMetrics) ReuseSolverStuck(curve int16, n int) {
	r.stuck.WithLabelValues(v1.Curve(curve).String()).Add(float64(n))
}

func (r reuseSolverMetrics) ReuseSolverError(curve int16, n int) {
	r.errs.WithLabelValues(v1.Curve(curve).String()).Add(float64(n))
}

func resolveIntConfig(cmd *cobra.Command, flag, env string, flagVal int) (int, error) {
	if cmd.Flags().Changed(flag) {
		return flagVal, nil
	}
	if v, ok := os.LookupEnv(env); ok {
		n, err := strconv.Atoi(v)
		if err != nil {
			return 0, fmt.Errorf("%s %q: %w", env, v, err)
		}
		return n, nil
	}
	return flagVal, nil
}

func resolveInt64Config(cmd *cobra.Command, flag, env string, flagVal int64) (int64, error) {
	if cmd.Flags().Changed(flag) {
		return flagVal, nil
	}
	if v, ok := os.LookupEnv(env); ok {
		n, err := strconv.ParseInt(v, 10, 64)
		if err != nil {
			return 0, fmt.Errorf("%s %q: %w", env, v, err)
		}
		return n, nil
	}
	return flagVal, nil
}

func resolveDurationConfig(cmd *cobra.Command, flag, env string, flagVal time.Duration) (time.Duration, error) {
	if cmd.Flags().Changed(flag) {
		return flagVal, nil
	}
	if v, ok := os.LookupEnv(env); ok {
		d, err := time.ParseDuration(v)
		if err != nil {
			return 0, fmt.Errorf("%s %q: %w", env, v, err)
		}
		return d, nil
	}
	return flagVal, nil
}
