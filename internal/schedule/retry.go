package schedule

import (
	"context"
	"fmt"
	"sync/atomic"
	"time"

	"bn/internal/dispatch"
	"bn/internal/schedqueue"
)

const (
	scheduleDamperMaxReadyMsgs   = 500
	scheduleDamperTTL            = 250 * time.Millisecond
	scheduleDamperMaxDampedPolls = 5
)

type nackReportingSink interface {
	PublishBatchReportNacked(ctx context.Context, queue string, bodies [][]byte) ([][]byte, error)
}

func NewBackpressurePublisher(sink nackReportingSink, probe func(shard string) (int, error), rr *schedqueue.RoundRobin, nShards int, poll time.Duration) (Publisher, error) {
	switch {
	case sink == nil:
		return nil, fmt.Errorf("backpressure publisher: sink is required")
	case rr == nil:
		return nil, fmt.Errorf("backpressure publisher: round-robin is required")
	case nShards < 1:
		return nil, fmt.Errorf("backpressure publisher: nShards must be >= 1, got %d", nShards)
	case poll <= 0:
		return nil, fmt.Errorf("backpressure publisher: poll must be > 0, got %s", poll)
	}
	gate, err := dispatch.NewCapGate(probe, scheduleDamperMaxReadyMsgs, scheduleDamperTTL)
	if err != nil {
		return nil, fmt.Errorf("backpressure publisher: %w", err)
	}
	return newBackpressurePublisher(sink, rr, nShards, gate, poll, scheduleDamperMaxDampedPolls), nil
}

func newBackpressurePublisher(sink nackReportingSink, rr *schedqueue.RoundRobin, nShards int, gate *dispatch.CapGate, poll time.Duration, maxDampedPolls int) *backpressurePublisher {
	return &backpressurePublisher{sink: sink, rr: rr, nShards: nShards, gate: gate, poll: poll, maxDampedPolls: maxDampedPolls}
}

type backpressurePublisher struct {
	sink           nackReportingSink
	rr             *schedqueue.RoundRobin
	nShards        int
	gate           *dispatch.CapGate
	poll           time.Duration
	maxDampedPolls int

	waited      atomic.Bool
	probeFailed atomic.Bool
}

func (p *backpressurePublisher) PublishBatch(ctx context.Context, bodies [][]byte) error {
	if len(bodies) == 0 {
		return nil
	}
	pending := bodies
	damped := 0
	for {
		shard, clear := p.reserve()
		if !clear && damped < p.maxDampedPolls {
			p.waited.Store(true)
			damped++
			if err := sleepCtx(ctx, p.poll); err != nil {
				return err
			}
			continue
		}
		if !clear {
			shard = p.rr.Next()
		}
		damped = 0
		nacked, err := p.sink.PublishBatchReportNacked(ctx, shard, pending)
		if err != nil {
			return err
		}
		if len(nacked) == 0 {
			return nil
		}
		p.waited.Store(true)
		pending = nacked
		if err := sleepCtx(ctx, p.poll); err != nil {
			return err
		}
	}
}

func (p *backpressurePublisher) reserve() (string, bool) {
	for i := 0; i < p.nShards; i++ {
		shard := p.rr.Next()
		clear, err := p.gate.Allow(shard)
		if err != nil {
			p.probeFailed.Store(true)
			return shard, true
		}
		if clear {
			return shard, true
		}
	}
	return "", false
}

func (p *backpressurePublisher) Backpressured() bool { return p.waited.Swap(false) }

func (p *backpressurePublisher) DamperProbeFailed() bool { return p.probeFailed.Swap(false) }

func sleepCtx(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}
