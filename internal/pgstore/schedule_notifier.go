package pgstore

import (
	"context"
	"fmt"
	"log/slog"
	"sync/atomic"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
)

const scheduleNotifyInterval = 100 * time.Millisecond

type ScheduleNotifier struct {
	pool   *pgxpool.Pool
	log    *slog.Logger
	dirty  atomic.Bool
	cancel context.CancelFunc
	done   chan struct{}
}

func (s *Store) StartScheduleNotifier(ctx context.Context, log *slog.Logger) (*ScheduleNotifier, error) {
	if log == nil {
		return nil, fmt.Errorf("schedule notifier: logger is required")
	}
	runCtx, cancel := context.WithCancel(ctx)
	n := &ScheduleNotifier{
		pool:   s.pool,
		log:    log,
		cancel: cancel,
		done:   make(chan struct{}),
	}
	s.scheduleNotifier = n
	go n.run(runCtx)
	return n, nil
}

func (n *ScheduleNotifier) Signal() {
	if n == nil {
		return
	}
	n.dirty.Store(true)
}

func (n *ScheduleNotifier) run(ctx context.Context) {
	defer close(n.done)
	t := time.NewTicker(scheduleNotifyInterval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			if !n.dirty.Swap(false) {
				continue
			}
			if err := n.fire(ctx); err != nil {
				if ctx.Err() != nil {
					return
				}
				n.dirty.Store(true)
				n.log.Warn("NOTIFY schedule failed; will retry next tick", "err", err)
			}
		}
	}
}

func (n *ScheduleNotifier) fire(ctx context.Context) error {
	conn, err := n.pool.Acquire(ctx)
	if err != nil {
		return fmt.Errorf("acquire schedule-notify connection: %w", err)
	}
	defer conn.Release()
	if _, err := conn.Exec(ctx, "NOTIFY schedule"); err != nil {
		return fmt.Errorf("notify schedule: %w", err)
	}
	return nil
}

func (n *ScheduleNotifier) Close() {
	if n == nil {
		return
	}
	n.cancel()
	<-n.done
}
