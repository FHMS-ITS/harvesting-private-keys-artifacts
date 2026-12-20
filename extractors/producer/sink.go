package producer

import (
	"context"
	"errors"
	"sync"

	bnv1 "bn/schemas/gen/go/biased_nonces/v1"
)

type SubmitSink interface {
	Submit(ctx context.Context, b *bnv1.Bundle) error
	Close() error
}

type RecordingSubmitSink struct {
	mu          sync.Mutex
	bundles     []*bnv1.Bundle
	submitErr   error
	closeErr    error
	closeCalled bool
}

func (r *RecordingSubmitSink) Bundles() []*bnv1.Bundle {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]*bnv1.Bundle, len(r.bundles))
	copy(out, r.bundles)
	return out
}

func (r *RecordingSubmitSink) SetSubmitErr(err error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.submitErr = err
}

func (r *RecordingSubmitSink) SetCloseErr(err error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.closeErr = err
}

func (r *RecordingSubmitSink) Submit(_ context.Context, b *bnv1.Bundle) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.submitErr != nil {
		return r.submitErr
	}
	r.bundles = append(r.bundles, b)
	return nil
}

func (r *RecordingSubmitSink) Close() error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closeCalled {
		return errors.New("RecordingSubmitSink.Close: already closed")
	}
	r.closeCalled = true
	return r.closeErr
}

type CountingSink struct {
	bundles int
	sigs    int
}

func (c *CountingSink) Submit(_ context.Context, b *bnv1.Bundle) error {
	c.bundles++
	c.sigs += len(b.Signatures)
	return nil
}

func (c *CountingSink) Close() error { return nil }

func (c *CountingSink) Bundles() int { return c.bundles }
func (c *CountingSink) Sigs() int    { return c.sigs }
