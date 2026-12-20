package pgstore

import (
	"context"
	"fmt"
	"log/slog"
	"math/rand"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
)

type NotifyDoorbell struct {
	pool    *pgxpool.Pool
	channel string
	log     *slog.Logger
	wake    chan struct{}
	cancel  context.CancelFunc
	done    chan struct{}
	conn    *pgxpool.Conn
}

const reconnectBase = 200 * time.Millisecond

func reconnectDelay() time.Duration {
	j := int64(reconnectBase / 4)
	return reconnectBase - time.Duration(j) + time.Duration(rand.Int63n(2*j+1))
}

func (s *Store) Listen(ctx context.Context, channel string, log *slog.Logger) (*NotifyDoorbell, error) {
	if log == nil {
		return nil, fmt.Errorf("listen %s: logger is required", channel)
	}
	drainCtx, cancel := context.WithCancel(ctx)
	d := &NotifyDoorbell{
		pool:    s.pool,
		channel: channel,
		log:     log,
		wake:    make(chan struct{}, 1),
		cancel:  cancel,
		done:    make(chan struct{}),
	}
	if err := d.connect(drainCtx); err != nil {
		cancel()
		return nil, err
	}
	go d.drain(drainCtx)
	return d, nil
}

func (d *NotifyDoorbell) connect(ctx context.Context) error {
	conn, err := d.pool.Acquire(ctx)
	if err != nil {
		return fmt.Errorf("acquire %s listener connection: %w", d.channel, err)
	}
	if _, err := conn.Exec(ctx, "LISTEN "+d.channel); err != nil {
		conn.Release()
		return fmt.Errorf("listen %s: %w", d.channel, err)
	}
	d.conn = conn
	return nil
}

func (d *NotifyDoorbell) drain(ctx context.Context) {
	defer close(d.done)
	for {
		if ctx.Err() != nil {
			return
		}
		if d.conn == nil {
			if err := d.connect(ctx); err != nil {
				if ctx.Err() != nil {
					return
				}
				d.log.Warn("doorbell reconnect failed; retrying", "channel", d.channel, "err", err)
				if !sleepCtx(ctx, reconnectDelay()) {
					return
				}
				continue
			}
		}
		if _, err := d.conn.Conn().WaitForNotification(ctx); err != nil {
			if ctx.Err() != nil {
				return
			}
			d.conn.Release()
			d.conn = nil
			d.log.Warn("doorbell listen connection dropped; reconnecting", "channel", d.channel, "err", err)
			if !sleepCtx(ctx, reconnectDelay()) {
				return
			}
			continue
		}
		select {
		case d.wake <- struct{}{}:
		default:
		}
	}
}

func sleepCtx(ctx context.Context, d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return true
	}
}

func (d *NotifyDoorbell) C() <-chan struct{} { return d.wake }

func (d *NotifyDoorbell) Close() {
	d.cancel()
	<-d.done
	if d.conn != nil {
		d.conn.Release()
		d.conn = nil
	}
}
