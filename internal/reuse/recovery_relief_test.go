package reuse

import (
	"context"
	"errors"
	"sync"
	"testing"

	"github.com/jackc/pgx/v5/pgconn"

	"bn/internal/pgstore"
)

type reliefStore struct {
	results []reliefResult
	i       int
}

type reliefResult struct {
	processed bool
	err       error
}

func (s *reliefStore) ProcessNextPendingReuse(_ context.Context, _ pgstore.ComponentSolveFunc, _ *pgstore.ReuseSolveMemo) (bool, pgstore.ReuseTransitions, pgstore.ReuseSkips, error) {
	if s.i >= len(s.results) {
		return false, nil, nil, nil
	}
	r := s.results[s.i]
	s.i++
	return r.processed, nil, nil, r.err
}

func reliefNoSolve([]pgstore.ReuseMember) ([]pgstore.NonceReuseFinding, []pgstore.SharedNonceRecovery, int, error) {
	return nil, nil, 0, nil
}

func TestDrainPendingConcurrentSwallowsDeadlock(t *testing.T) {
	dl := &pgconn.PgError{Code: "40P01", Message: "deadlock detected"}
	s := &reliefStore{results: []reliefResult{{err: dl}}}
	drained, _, _, deadlocks, err := DrainPendingConcurrent(context.Background(), s, reliefNoSolve, 1, pgstore.NewReuseSolveMemo())
	if err != nil {
		t.Fatalf("DrainPendingConcurrent err = %v, want nil (40P01 swallowed so the errgroup never cancels peers)", err)
	}
	if deadlocks != 1 {
		t.Fatalf("deadlocks = %d, want 1 (the 40P01 must be counted for bn_reuse_deadlock_total)", deadlocks)
	}
	if drained != 0 {
		t.Fatalf("drained = %d, want 0", drained)
	}
}

func TestDrainPendingConcurrentPropagatesNonDeadlock(t *testing.T) {
	boom := errors.New("connection reset")
	s := &reliefStore{results: []reliefResult{{err: boom}}}
	_, _, _, deadlocks, err := DrainPendingConcurrent(context.Background(), s, reliefNoSolve, 1, pgstore.NewReuseSolveMemo())
	if !errors.Is(err, boom) {
		t.Fatalf("DrainPendingConcurrent err = %v, want the underlying non-40P01 error surfaced unchanged", err)
	}
	if deadlocks != 0 {
		t.Fatalf("deadlocks = %d, want 0 (a non-40P01 error is not a deadlock)", deadlocks)
	}
}

type reliefConcStore struct {
	mu        sync.Mutex
	deadlocks int
}

func (s *reliefConcStore) ProcessNextPendingReuse(_ context.Context, _ pgstore.ComponentSolveFunc, _ *pgstore.ReuseSolveMemo) (bool, pgstore.ReuseTransitions, pgstore.ReuseSkips, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.deadlocks > 0 {
		s.deadlocks--
		return false, nil, nil, &pgconn.PgError{Code: "40P01", Message: "deadlock detected"}
	}
	return false, nil, nil, nil
}

func TestDrainPendingConcurrentAggregatesDeadlockCount(t *testing.T) {
	s := &reliefConcStore{deadlocks: 2}
	drained, _, _, deadlocks, err := DrainPendingConcurrent(context.Background(), s, reliefNoSolve, 2, pgstore.NewReuseSolveMemo())
	if err != nil {
		t.Fatalf("DrainPendingConcurrent err = %v, want nil (both 40P01 swallowed, neither peer cancelled)", err)
	}
	if deadlocks != 2 {
		t.Fatalf("aggregated deadlocks = %d, want 2 (each errgroup drainer hit one 40P01)", deadlocks)
	}
	if drained != 0 {
		t.Fatalf("drained = %d, want 0", drained)
	}
}
