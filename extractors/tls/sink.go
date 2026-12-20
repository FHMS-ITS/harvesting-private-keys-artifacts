package main

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"

	bnv1 "bn/schemas/gen/go/biased_nonces/v1"
	"producer"

	"github.com/google/uuid"
)

var errAlreadyClosed = errors.New("submit sink: already closed")

type batchSubmitFn func(ctx context.Context, req *bnv1.SubmitRequest) (*bnv1.SubmitResponse, error)

type GrpcBatchSink struct {
	submit         batchSubmitFn
	submitDeadline time.Duration
	maxRetries     int
	backoff        producer.BackoffFn

	mu     sync.Mutex
	closed bool
}

func NewGrpcBatchSink(client bnv1.IngestServiceClient, submitDeadline time.Duration, maxRetries int) (*GrpcBatchSink, error) {
	submit := func(ctx context.Context, req *bnv1.SubmitRequest) (*bnv1.SubmitResponse, error) {
		return client.SubmitBatch(ctx, req)
	}
	return newGrpcBatchSink(submit, submitDeadline, maxRetries, producer.DefaultBackoff)
}

func newGrpcBatchSink(submit batchSubmitFn, submitDeadline time.Duration, maxRetries int, backoff producer.BackoffFn) (*GrpcBatchSink, error) {
	if submit == nil {
		return nil, errors.New("newGrpcBatchSink: submit is nil")
	}
	if submitDeadline <= 0 {
		return nil, fmt.Errorf("newGrpcBatchSink: submitDeadline must be > 0, got %v", submitDeadline)
	}
	if maxRetries < 0 {
		return nil, fmt.Errorf("newGrpcBatchSink: maxRetries must be >= 0, got %d", maxRetries)
	}
	if backoff == nil {
		return nil, errors.New("newGrpcBatchSink: backoff is nil")
	}
	return &GrpcBatchSink{
		submit:         submit,
		submitDeadline: submitDeadline,
		maxRetries:     maxRetries,
		backoff:        backoff,
	}, nil
}

func (g *GrpcBatchSink) Submit(ctx context.Context, b *bnv1.Bundle) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.closed {
		return errors.New("GrpcBatchSink.Submit: sink is closed")
	}
	req := &bnv1.SubmitRequest{SubmissionId: uuid.NewString(), Bundle: b}

	var lastErr error
	for attempt := 0; attempt <= g.maxRetries; attempt++ {
		resp, err := g.sendWithDeadline(ctx, req)
		if err == nil {
			if resp.RejectedCount > 0 {
				return fmt.Errorf("GrpcBatchSink.Submit: server rejected %d bundle(s): %s", resp.RejectedCount, resp.ErrorMessage)
			}
			return nil
		}
		if !producer.IsTransient(err) {
			return fmt.Errorf("GrpcBatchSink.Submit: fatal: %w", err)
		}
		lastErr = err
		if attempt == g.maxRetries {
			break
		}
		if waitErr := producer.SleepCtx(ctx, g.backoff(attempt)); waitErr != nil {
			return waitErr
		}
	}
	return fmt.Errorf("GrpcBatchSink.Submit: gave up after %d retries: %w", g.maxRetries, lastErr)
}

func (g *GrpcBatchSink) sendWithDeadline(ctx context.Context, req *bnv1.SubmitRequest) (*bnv1.SubmitResponse, error) {
	deadlineCtx, cancel := context.WithTimeout(ctx, g.submitDeadline)
	defer cancel()
	return g.submit(deadlineCtx, req)
}

func (g *GrpcBatchSink) Close() error {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.closed {
		return errAlreadyClosed
	}
	g.closed = true
	return nil
}
