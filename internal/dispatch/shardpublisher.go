package dispatch

import (
	"context"
	"errors"
	"fmt"

	"bn/internal/amqp"
)

type Publisher interface {
	Reserve(ctx context.Context) (clear bool, err error)
	Publish(ctx context.Context, bodies [][]byte) (nacked bool, err error)
}

type ShardPublisher struct {
	nextShard func() string
	nShards   int
	gate      *CapGate
	publish   func(ctx context.Context, shard string, bodies [][]byte) error
	reserved  string
}

func NewShardPublisher(nextShard func() string, nShards int, gate *CapGate, publish func(context.Context, string, [][]byte) error) (*ShardPublisher, error) {
	switch {
	case nextShard == nil:
		return nil, fmt.Errorf("shard publisher: nextShard is required")
	case nShards < 1:
		return nil, fmt.Errorf("shard publisher: nShards must be >= 1, got %d", nShards)
	case gate == nil:
		return nil, fmt.Errorf("shard publisher: gate is required")
	case publish == nil:
		return nil, fmt.Errorf("shard publisher: publish is required")
	}
	return &ShardPublisher{nextShard: nextShard, nShards: nShards, gate: gate, publish: publish}, nil
}

func (p *ShardPublisher) Reserve(_ context.Context) (bool, error) {
	for i := 0; i < p.nShards; i++ {
		shard := p.nextShard()
		clear, err := p.gate.Allow(shard)
		if err != nil {
			return false, err
		}
		if clear {
			p.reserved = shard
			return true, nil
		}
	}
	return false, nil
}

func (p *ShardPublisher) Publish(ctx context.Context, bodies [][]byte) (bool, error) {
	if p.reserved == "" {
		return false, fmt.Errorf("shard publisher: Publish called with no reserved shard (missing Reserve)")
	}
	shard := p.reserved
	p.reserved = ""
	if err := p.publish(ctx, shard, bodies); err != nil {
		if errors.Is(err, amqp.ErrNacked) {
			return true, nil
		}
		return false, fmt.Errorf("publish dispatch batch: %w", err)
	}
	return false, nil
}

func PublishOnly(publish func(context.Context, [][]byte) error) Publisher {
	return publishOnly{publish: publish}
}

type publishOnly struct {
	publish func(context.Context, [][]byte) error
}

func (publishOnly) Reserve(context.Context) (bool, error) { return true, nil }

func (p publishOnly) Publish(ctx context.Context, bodies [][]byte) (bool, error) {
	if err := p.publish(ctx, bodies); err != nil {
		if errors.Is(err, amqp.ErrNacked) {
			return true, nil
		}
		return false, fmt.Errorf("publish dispatch batch: %w", err)
	}
	return false, nil
}
