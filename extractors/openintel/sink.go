package openintel

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"

	bnv1 "bn/schemas/gen/go/biased_nonces/v1"

	"github.com/google/uuid"
)

type SubmitSink interface {
	Submit(ctx context.Context, b *bnv1.Bundle) error
	Checkpoint() error
	Close() error
}

type RecordingSubmitSink struct {
	mu            sync.Mutex
	bundles       []*bnv1.Bundle
	submitErr     error
	checkpointErr error
	closeErr      error
	closeCalled   bool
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

func (r *RecordingSubmitSink) SetCheckpointErr(err error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.checkpointErr = err
}

func (r *RecordingSubmitSink) Checkpoint() error {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.checkpointErr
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

func (c *CountingSink) Checkpoint() error { return nil }

func (c *CountingSink) Close() error { return nil }

func (c *CountingSink) Bundles() int { return c.bundles }
func (c *CountingSink) Sigs() int    { return c.sigs }

type submitStream interface {
	Send(*bnv1.SubmitRequest) error
	CloseAndRecv() (*bnv1.SubmitResponse, error)
}

type streamFactory func(ctx context.Context) (submitStream, context.CancelFunc, error)

type GrpcSubmitSink struct {
	factory        streamFactory
	submitDeadline time.Duration
	maxRetries     int
	backoff        backoffFn

	parentCtx context.Context

	mu           sync.Mutex
	stream       submitStream
	streamCancel context.CancelFunc
	closed       bool
}

func NewGrpcSubmitSink(parentCtx context.Context, client bnv1.IngestServiceClient, submitDeadline time.Duration, maxRetries int) (*GrpcSubmitSink, error) {
	factory := func(ctx context.Context) (submitStream, context.CancelFunc, error) {
		sctx, cancel := context.WithCancel(ctx)
		s, err := client.SubmitStream(sctx)
		if err != nil {
			cancel()
			return nil, nil, err
		}
		return s, cancel, nil
	}
	return newGrpcSubmitSink(parentCtx, factory, submitDeadline, maxRetries, defaultBackoff)
}

func newGrpcSubmitSink(parentCtx context.Context, factory streamFactory, submitDeadline time.Duration, maxRetries int, backoff backoffFn) (*GrpcSubmitSink, error) {
	if submitDeadline <= 0 {
		return nil, fmt.Errorf("newGrpcSubmitSink: submitDeadline must be > 0, got %v", submitDeadline)
	}
	if maxRetries < 0 {
		return nil, fmt.Errorf("newGrpcSubmitSink: maxRetries must be >= 0, got %d", maxRetries)
	}
	if backoff == nil {
		return nil, errors.New("newGrpcSubmitSink: backoff is nil")
	}
	g := &GrpcSubmitSink{
		factory:        factory,
		submitDeadline: submitDeadline,
		maxRetries:     maxRetries,
		backoff:        backoff,
		parentCtx:      parentCtx,
	}
	if err := g.openStream(); err != nil {
		return nil, fmt.Errorf("newGrpcSubmitSink: open SubmitStream: %w", err)
	}
	return g, nil
}

func (g *GrpcSubmitSink) openStream() error {
	stream, cancel, err := g.factory(g.parentCtx)
	if err != nil {
		return err
	}
	g.stream = stream
	g.streamCancel = cancel
	return nil
}

func (g *GrpcSubmitSink) dropStream() {
	if g.streamCancel != nil {
		g.streamCancel()
		g.streamCancel = nil
	}
	g.stream = nil
}

func (g *GrpcSubmitSink) Submit(ctx context.Context, b *bnv1.Bundle) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.closed {
		return errors.New("GrpcSubmitSink.Submit: sink is closed")
	}
	req := &bnv1.SubmitRequest{SubmissionId: uuid.NewString(), Bundle: b}

	var lastErr error
	for attempt := 0; attempt <= g.maxRetries; attempt++ {
		if g.stream == nil {
			if err := g.openStream(); err != nil {
				if !isTransient(err) {
					return fmt.Errorf("GrpcSubmitSink.Submit: reopen: %w", err)
				}
				lastErr = err
				if attempt == g.maxRetries {
					break
				}
				if waitErr := sleepCtx(ctx, g.backoff(attempt)); waitErr != nil {
					return waitErr
				}
				continue
			}
		}
		err := g.sendWithDeadline(ctx, req)
		if err == nil {
			return nil
		}
		g.dropStream()
		if !isTransient(err) {
			return fmt.Errorf("GrpcSubmitSink.Submit: fatal: %w", err)
		}
		lastErr = err
		if attempt == g.maxRetries {
			break
		}
		if waitErr := sleepCtx(ctx, g.backoff(attempt)); waitErr != nil {
			return waitErr
		}
	}
	return fmt.Errorf("GrpcSubmitSink.Submit: gave up after %d retries: %w", g.maxRetries, lastErr)
}

func (g *GrpcSubmitSink) sendWithDeadline(ctx context.Context, req *bnv1.SubmitRequest) error {
	deadlineCtx, cancel := context.WithTimeout(ctx, g.submitDeadline)
	defer cancel()
	done := make(chan error, 1)
	stream := g.stream
	go func() { done <- stream.Send(req) }()
	select {
	case err := <-done:
		return err
	case <-deadlineCtx.Done():
		return fmt.Errorf("send deadline %v exceeded: %w", g.submitDeadline, deadlineCtx.Err())
	}
}

func (g *GrpcSubmitSink) Checkpoint() error {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.closed {
		return errors.New("GrpcSubmitSink.Checkpoint: sink is closed")
	}
	if g.stream == nil {
		return nil
	}
	stream := g.stream
	cancel := g.streamCancel
	g.stream = nil
	g.streamCancel = nil
	resp, err := stream.CloseAndRecv()
	if cancel != nil {
		cancel()
	}
	if err != nil {
		return fmt.Errorf("GrpcSubmitSink.Checkpoint: CloseAndRecv: %w", err)
	}
	if resp.RejectedCount > 0 {
		return fmt.Errorf("GrpcSubmitSink.Checkpoint: server rejected %d bundle(s): %s", resp.RejectedCount, resp.ErrorMessage)
	}
	return nil
}

func (g *GrpcSubmitSink) Close() error {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.closed {
		return errors.New("GrpcSubmitSink.Close: already closed")
	}
	g.closed = true
	if g.stream == nil {
		return nil
	}
	stream := g.stream
	cancel := g.streamCancel
	g.stream = nil
	g.streamCancel = nil
	resp, err := stream.CloseAndRecv()
	if cancel != nil {
		cancel()
	}
	if err != nil {
		return fmt.Errorf("GrpcSubmitSink.Close: CloseAndRecv: %w", err)
	}
	if resp.RejectedCount > 0 {
		return fmt.Errorf("GrpcSubmitSink.Close: server rejected %d bundle(s): %s", resp.RejectedCount, resp.ErrorMessage)
	}
	return nil
}
