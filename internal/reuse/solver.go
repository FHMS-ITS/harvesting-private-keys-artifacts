package reuse

import (
	"context"
	"fmt"
	"log/slog"
	"math"
	"sync"
	"sync/atomic"
	"time"

	"bn/internal/pgstore"
)

const reuseSolverSlowSolve = 5 * time.Second

type ReuseSolverStore interface {
	PendingReuseSolverComponents(ctx context.Context) ([]pgstore.ReuseSolverPoint, error)
	WalkReuseComponentReadOnly(ctx context.Context, curve int16, r []byte) ([]pgstore.ReuseMember, []byte, bool, error)
	ApplyReuseRecoveries(ctx context.Context, findings []pgstore.NonceReuseFinding, recoveries []pgstore.SharedNonceRecovery) (pgstore.ReuseTransitions, error)
	ReuseSolverStuckEdgeCount(ctx context.Context, root []byte) (edgeCount int64, budgetSig string, found bool, err error)
	MarkReuseComponentStuck(ctx context.Context, root []byte, edgeCount int64, budgetSig string) error
}

type ReuseSolverMetrics interface {
	ReuseSolverKeysRecovered(cause pgstore.RecoveryCause, n int)
	ReuseSolverStuck(curve int16, n int)
	ReuseSolverError(curve int16, n int)
}

type ReuseSolverWorker struct {
	store             ReuseSolverStore
	metrics           ReuseSolverMetrics
	budget            SeedBudget
	componentDeadline time.Duration
	concurrency       int
	pollInterval      time.Duration
	maxPollInterval   time.Duration
	logThreshold      int
	log               *slog.Logger
}

func nextPollInterval(current, minInterval, maxInterval time.Duration, productive bool) time.Duration {
	if productive {
		return minInterval
	}
	next := current * 2
	if next > maxInterval {
		return maxInterval
	}
	return next
}

type passStats struct {
	solved    atomic.Int64
	recovered atomic.Int64
	deferred  atomic.Int64
	stuck     atomic.Int64
	errored   atomic.Int64
	skipped   atomic.Int64
}

func NewReuseSolverWorker(store ReuseSolverStore, metrics ReuseSolverMetrics, budget SeedBudget, componentDeadline time.Duration, concurrency int, pollInterval, maxPollInterval time.Duration, logThreshold int, log *slog.Logger) (*ReuseSolverWorker, error) {
	if store == nil || metrics == nil || log == nil {
		return nil, fmt.Errorf("reuse solver: store, metrics and log are required")
	}
	if budget.MaxCycleEdges < 4 {
		return nil, fmt.Errorf("reuse solver: budget MaxCycleEdges must be >= 4, got %d", budget.MaxCycleEdges)
	}
	if componentDeadline <= 0 {
		return nil, fmt.Errorf("reuse solver: componentDeadline must be > 0, got %s", componentDeadline)
	}
	if concurrency < 1 {
		return nil, fmt.Errorf("reuse solver: concurrency must be >= 1, got %d", concurrency)
	}
	if pollInterval <= 0 {
		return nil, fmt.Errorf("reuse solver: pollInterval must be > 0, got %s", pollInterval)
	}
	if maxPollInterval < pollInterval {
		return nil, fmt.Errorf("reuse solver: maxPollInterval (%s) must be >= pollInterval (%s)", maxPollInterval, pollInterval)
	}
	if logThreshold < 1 {
		return nil, fmt.Errorf("reuse solver: logThreshold must be >= 1, got %d", logThreshold)
	}
	return &ReuseSolverWorker{
		store: store, metrics: metrics, budget: budget, componentDeadline: componentDeadline,
		concurrency: concurrency, pollInterval: pollInterval, maxPollInterval: maxPollInterval,
		logThreshold: logThreshold, log: log,
	}, nil
}

func (w *ReuseSolverWorker) Run(ctx context.Context) error {
	interval := w.pollInterval
	timer := time.NewTimer(0)
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-timer.C:
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		productive, err := w.pass(ctx)
		if err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			w.log.Warn("reuse solver pass failed; retrying next tick", "err", err)
		}
		prev := interval
		interval = nextPollInterval(interval, w.pollInterval, w.maxPollInterval, productive)
		if interval != prev {
			w.log.Info("reuse solver poll cadence changed", "interval", interval, "productive", productive)
		}
		timer.Reset(interval)
	}
}

func (w *ReuseSolverWorker) pass(ctx context.Context) (bool, error) {
	points, err := w.store.PendingReuseSolverComponents(ctx)
	if err != nil {
		return false, err
	}
	started := time.Now()
	w.log.Info("reuse solver pass started", "points", len(points))
	var stats passStats
	var covered sync.Map
	sem := make(chan struct{}, w.concurrency)
	var wg sync.WaitGroup
loop:
	for _, p := range points {
		if ctx.Err() != nil {
			break
		}
		select {
		case sem <- struct{}{}:
		case <-ctx.Done():
			break loop
		}
		wg.Add(1)
		go func(p pgstore.ReuseSolverPoint) {
			defer wg.Done()
			defer func() { <-sem }()
			if err := w.solveComponentAt(ctx, p, &covered, &stats); err != nil && ctx.Err() == nil {
				stats.errored.Add(1)
				w.metrics.ReuseSolverError(p.Curve, 1)
				w.log.Warn("reuse solver: component solve failed", "curve", p.Curve, "err", err)
			}
		}(p)
	}
	wg.Wait()
	productive := stats.recovered.Load() > 0
	if ctx.Err() == nil {
		w.log.Info("reuse solver pass complete",
			"points", len(points), "components_solved", stats.solved.Load(),
			"keys_recovered", stats.recovered.Load(), "deferred", stats.deferred.Load(),
			"stuck", stats.stuck.Load(), "errored", stats.errored.Load(),
			"skipped_known_stuck", stats.skipped.Load(),
			"elapsed", time.Since(started).Round(time.Second))
	}
	return productive, ctx.Err()
}

func (w *ReuseSolverWorker) solveComponentAt(ctx context.Context, p pgstore.ReuseSolverPoint, covered *sync.Map, stats *passStats) error {
	if _, done := covered.Load(pointKey(p.Curve, p.R)); done {
		return nil
	}
	members, root, complete, err := w.store.WalkReuseComponentReadOnly(ctx, p.Curve, p.R)
	if err != nil {
		return err
	}
	if !complete {
		stats.deferred.Add(1)
		return nil
	}
	keySet := make(map[string]struct{})
	pointSet := make(map[string]struct{})
	for _, m := range members {
		pk := pointKey(m.Curve, m.R)
		covered.Store(pk, struct{}{})
		pointSet[pk] = struct{}{}
		keySet[string(m.Pubkey)] = struct{}{}
	}
	if len(members) == 0 {
		return nil
	}
	nKeys, nPoints := len(keySet), len(pointSet)
	notable := nKeys >= w.logThreshold
	if notable {
		w.log.Info("loaded component", "curve", p.Curve, "keys", nKeys, "points", nPoints, "members", len(members))
	}

	edgeCount := int64(len(members))
	sig := w.budgetSig()
	prevEdges, prevSig, stuck, err := w.store.ReuseSolverStuckEdgeCount(ctx, root)
	if err != nil {
		return err
	}
	if stuck && edgeCount <= prevEdges && prevSig == sig {
		stats.skipped.Add(1)
		return nil
	}

	b := w.budget
	b.Deadline = time.Now().Add(w.componentDeadline)
	solveStart := time.Now()
	findings, recoveries, cstats, err := solveComponent(members, math.MaxInt32, b, w.log)
	if err != nil {
		return err
	}
	elapsed := time.Since(solveStart)
	transitions, err := w.store.ApplyReuseRecoveries(ctx, findings, recoveries)
	if err != nil {
		return err
	}
	var recovered int
	for cause, n := range transitions {
		w.metrics.ReuseSolverKeysRecovered(cause, n)
		recovered += n
	}
	stats.solved.Add(1)
	stats.recovered.Add(int64(recovered))
	if notable || elapsed >= reuseSolverSlowSolve {
		w.log.Info("solved component", "curve", p.Curve, "keys", nKeys, "recovered", recovered,
			"members", len(members), "elapsed", elapsed.Round(time.Second))
	}
	if cstats.Stuck > 0 {
		stats.stuck.Add(int64(cstats.Stuck))
		if err := w.store.MarkReuseComponentStuck(ctx, root, edgeCount, sig); err != nil {
			return err
		}
		w.metrics.ReuseSolverStuck(p.Curve, cstats.Stuck)
		w.log.Warn("reuse solver: component ABORTED over budget — recorded for retry when new data grows it",
			"curve", p.Curve, "keys", nKeys, "members", edgeCount, "maxCycleEdges", b.MaxCycleEdges,
			"elapsed", elapsed.Round(time.Second))
	}
	return nil
}

func (w *ReuseSolverWorker) budgetSig() string {
	return fmt.Sprintf("e%d-s%d-d%d", w.budget.MaxCycleEdges, w.budget.MaxSolves, w.componentDeadline.Nanoseconds())
}

func pointKey(curve int16, r []byte) string {
	return string(append([]byte{byte(curve >> 8), byte(curve)}, r...))
}
