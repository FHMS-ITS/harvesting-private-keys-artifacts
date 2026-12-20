package reuse

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"sync"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
	"golang.org/x/sync/errgroup"

	"bn/internal/pgstore"
	"bn/internal/recover"
	v1 "bn/schemas/gen/go/biased_nonces/v1"
)

type RecoveryStore interface {
	ProcessNextPendingReuse(ctx context.Context, solve pgstore.ComponentSolveFunc, memo *pgstore.ReuseSolveMemo) (bool, pgstore.ReuseTransitions, pgstore.ReuseSkips, error)
}

type RecoveryMetrics interface {
	ReuseKeysBroken(cause pgstore.RecoveryCause, n int)
	ReuseComponentsSkipped(curve int16, n int)
	ReuseDeadlocks(n int)
}

type Doorbell interface {
	C() <-chan struct{}
}

type RecoveryWorker struct {
	store        RecoveryStore
	doorbell     Doorbell
	solve        pgstore.ComponentSolveFunc
	metrics      RecoveryMetrics
	memo         *pgstore.ReuseSolveMemo
	concurrency  int
	pollInterval time.Duration
	log          *slog.Logger
}

func NewRecoveryWorker(store RecoveryStore, doorbell Doorbell, solve pgstore.ComponentSolveFunc, metrics RecoveryMetrics, concurrency int, pollInterval time.Duration, log *slog.Logger) (*RecoveryWorker, error) {
	if store == nil || doorbell == nil || solve == nil || metrics == nil || log == nil {
		return nil, fmt.Errorf("reuse recovery worker: store, doorbell, solve, metrics and log are required")
	}
	if concurrency < 1 {
		return nil, fmt.Errorf("reuse recovery worker: concurrency must be >= 1, got %d", concurrency)
	}
	if pollInterval <= 0 {
		return nil, fmt.Errorf("reuse recovery worker: pollInterval must be > 0, got %s", pollInterval)
	}
	return &RecoveryWorker{store: store, doorbell: doorbell, solve: solve, metrics: metrics, memo: pgstore.NewReuseSolveMemo(), concurrency: concurrency, pollInterval: pollInterval, log: log}, nil
}

func (w *RecoveryWorker) Run(ctx context.Context) error {
	poll := time.NewTicker(w.pollInterval)
	defer poll.Stop()
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		_, transitions, skips, deadlocks, err := DrainPendingConcurrent(ctx, w.store, w.solve, w.concurrency, w.memo)
		for cause, n := range transitions {
			w.metrics.ReuseKeysBroken(cause, n)
		}
		for curve, n := range skips {
			w.metrics.ReuseComponentsSkipped(curve, n)
		}
		if deadlocks > 0 {
			w.log.Warn("reuse drain: components deadlocked against a peer drainer (40P01), left pending for retry", "count", deadlocks)
			w.metrics.ReuseDeadlocks(deadlocks)
		}
		if err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			w.log.Warn("reuse recovery drain failed; retrying next cycle", "err", err)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-w.doorbell.C():
		case <-poll.C:
		}
	}
}

func drainAll(ctx context.Context, store RecoveryStore, solve pgstore.ComponentSolveFunc, memo *pgstore.ReuseSolveMemo) (int, pgstore.ReuseTransitions, pgstore.ReuseSkips, int, error) {
	drained := 0
	transitions := pgstore.ReuseTransitions{}
	skips := pgstore.ReuseSkips{}
	deadlocks := 0
	for {
		if err := ctx.Err(); err != nil {
			return drained, transitions, skips, deadlocks, err
		}
		processed, tr, sk, err := store.ProcessNextPendingReuse(ctx, solve, memo)
		for cause, n := range tr {
			transitions[cause] += n
		}
		for curve, n := range sk {
			skips[curve] += n
		}
		if err != nil {
			if isReuseDeadlock(err) {
				deadlocks++
				return drained, transitions, skips, deadlocks, nil
			}
			return drained, transitions, skips, deadlocks, err
		}
		if !processed {
			return drained, transitions, skips, deadlocks, nil
		}
		drained++
	}
}

func isReuseDeadlock(err error) bool {
	var pgErr *pgconn.PgError
	return errors.As(err, &pgErr) && pgErr.Code == "40P01"
}

func DrainPending(ctx context.Context, store RecoveryStore, solve pgstore.ComponentSolveFunc, memo *pgstore.ReuseSolveMemo) (int, pgstore.ReuseTransitions, error) {
	drained, transitions, _, _, err := drainAll(ctx, store, solve, memo)
	return drained, transitions, err
}

func DrainPendingConcurrent(ctx context.Context, store RecoveryStore, solve pgstore.ComponentSolveFunc, concurrency int, memo *pgstore.ReuseSolveMemo) (int, pgstore.ReuseTransitions, pgstore.ReuseSkips, int, error) {
	if concurrency <= 1 {
		return drainAll(ctx, store, solve, memo)
	}
	var mu sync.Mutex
	total := pgstore.ReuseTransitions{}
	totalSkips := pgstore.ReuseSkips{}
	drained := 0
	deadlocks := 0
	g, gctx := errgroup.WithContext(ctx)
	for i := 0; i < concurrency; i++ {
		g.Go(func() error {
			n, tr, sk, dl, err := drainAll(gctx, store, solve, memo)
			mu.Lock()
			drained += n
			deadlocks += dl
			for cause, k := range tr {
				total[cause] += k
			}
			for curve, k := range sk {
				totalSkips[curve] += k
			}
			mu.Unlock()
			return err
		})
	}
	err := g.Wait()
	return drained, total, totalSkips, deadlocks, err
}

func NewComponentSolver(maxComponentNodes int, budget SeedBudget, log *slog.Logger) pgstore.ComponentSolveFunc {
	return func(members []pgstore.ReuseMember) ([]pgstore.NonceReuseFinding, []pgstore.SharedNonceRecovery, int, error) {
		b := budget
		if b.Deadline.IsZero() {
			b.Deadline = time.Now().Add(InlineDeadline)
		}
		findings, recoveries, stats, err := solveComponent(members, maxComponentNodes, b, log)
		return findings, recoveries, stats.SkippedTooLarge, err
	}
}

func solveComponent(members []pgstore.ReuseMember, maxComponentNodes int, budget SeedBudget, log *slog.Logger) ([]pgstore.NonceReuseFinding, []pgstore.SharedNonceRecovery, CycleStats, error) {
	if log == nil {
		return nil, nil, CycleStats{}, fmt.Errorf("reuse solve: nil logger")
	}
	if len(members) == 0 {
		return nil, nil, CycleStats{}, nil
	}

	dupRecs, err := recoverIntraKeyDupNonces(members)
	if err != nil {
		return nil, nil, CycleStats{}, fmt.Errorf("reuse solve: intra-key dup nonce: %w", err)
	}

	leverFindings, leverRecs, err := Detect(members)
	if err != nil {
		return nil, nil, CycleStats{}, fmt.Errorf("reuse solve: cross-key lever: %w", err)
	}

	cycleFindings, cycleRecs, cycleStats, err := CycleDetect(members, maxComponentNodes, budget, log)
	if err != nil {
		return nil, nil, CycleStats{}, fmt.Errorf("reuse solve: cyclic: %w", err)
	}

	findings := append(leverFindings, cycleFindings...)
	recoveries := mergeRecoveries(dupRecs, leverRecs, cycleRecs)
	return findings, recoveries, cycleStats, nil
}

func recoverIntraKeyDupNonces(members []pgstore.ReuseMember) ([]pgstore.SharedNonceRecovery, error) {
	type keyNonce struct {
		curve     int16
		r, pubkey string
	}
	groups := map[keyNonce][]int{}
	var order []keyNonce
	for i := range members {
		k := keyNonce{members[i].Curve, string(members[i].R), string(members[i].Pubkey)}
		if _, ok := groups[k]; !ok {
			order = append(order, k)
		}
		groups[k] = append(groups[k], i)
	}

	var recs []pgstore.SharedNonceRecovery
	for _, k := range order {
		idxs := groups[k]
		if len(idxs) < 2 {
			continue
		}
		a := members[idxs[0]]
		bi, found := -1, false
		for _, j := range idxs[1:] {
			if !bytes.Equal(members[j].MsgHash, a.MsgHash) {
				bi, found = j, true
				break
			}
		}
		if !found {
			continue
		}
		b := members[bi]
		priv, ok, err := recoverDupNonce(a, b)
		if err != nil {
			return nil, err
		}
		if !ok {
			continue
		}
		for i := range members {
			if bytes.Equal(members[i].Pubkey, a.Pubkey) {
				members[i].KnownPriv = priv
			}
		}
		recs = append(recs, pgstore.SharedNonceRecovery{
			Pubkey:  a.Pubkey,
			Source:  a.Source,
			Privkey: priv,
			Cause:   pgstore.CauseDupNonce,
		})
	}
	return recs, nil
}

func recoverDupNonce(a, b pgstore.ReuseMember) ([]byte, bool, error) {
	sigA, sigB := toSig(a), toSig(b)
	switch a.Algo {
	case int16(v1.Algo_ALGO_ECDSA):
		c, err := weierstrass(a.Curve)
		if err != nil {
			return nil, false, err
		}
		return recover.RecoverDupNonce(c, a.Pubkey, sigA, sigB, a.Normalized)
	case int16(v1.Algo_ALGO_SCHNORR):
		c, err := weierstrass(a.Curve)
		if err != nil {
			return nil, false, err
		}
		return recover.RecoverDupNonceSchnorr(c, a.Pubkey, sigA, sigB, a.Normalized)
	case int16(v1.Algo_ALGO_EDDSA):
		ec, err := edwards(a.Curve)
		if err != nil {
			return nil, false, err
		}
		return recover.RecoverDupNonceEdDSA(ec, a.Pubkey, sigA, sigB)
	default:
		return nil, false, fmt.Errorf("reuse: unknown algo %d", a.Algo)
	}
}

func mergeRecoveries(sets ...[]pgstore.SharedNonceRecovery) []pgstore.SharedNonceRecovery {
	seen := map[string]bool{}
	var out []pgstore.SharedNonceRecovery
	for _, set := range sets {
		for _, r := range set {
			if seen[string(r.Pubkey)] {
				continue
			}
			seen[string(r.Pubkey)] = true
			out = append(out, r)
		}
	}
	return out
}
