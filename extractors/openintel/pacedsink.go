package openintel

import (
	"context"
	"fmt"

	bnv1 "bn/schemas/gen/go/biased_nonces/v1"

	"openintel_extractor/pace"
)

type pacedSink struct {
	local  *pace.Pacer
	shared *pace.SharedPacer
	inner  SubmitSink
}

func NewPacedSink(local *pace.Pacer, shared *pace.SharedPacer, inner SubmitSink) SubmitSink {
	if local == nil && shared == nil {
		return inner
	}
	return &pacedSink{local: local, shared: shared, inner: inner}
}

func (p *pacedSink) Submit(ctx context.Context, b *bnv1.Bundle) error {
	if p.local != nil {
		p.local.Pace(1)
	}
	if p.shared != nil {
		if err := p.shared.Charge(1); err != nil {
			return fmt.Errorf("pacedSink: shared pot: %w", err)
		}
	}
	return p.inner.Submit(ctx, b)
}

func (p *pacedSink) Checkpoint() error { return p.inner.Checkpoint() }

func (p *pacedSink) Close() error { return p.inner.Close() }
