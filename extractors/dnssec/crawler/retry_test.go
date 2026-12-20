package main

import (
	"context"
	"errors"
	"io"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	bnv1 "bn/schemas/gen/go/biased_nonces/v1"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

func TestIsTransient_GrpcCodes(t *testing.T) {
	for _, tc := range []struct {
		name string
		err  error
		want bool
	}{
		{"unavailable", status.Error(codes.Unavailable, "server down"), true},
		{"deadline_exceeded", status.Error(codes.DeadlineExceeded, "timeout"), true},
		{"resource_exhausted", status.Error(codes.ResourceExhausted, "throttled"), true},
		{"aborted", status.Error(codes.Aborted, "concurrent state"), true},
		{"invalid_argument_fatal", status.Error(codes.InvalidArgument, "bad bundle"), false},
		{"permission_denied_fatal", status.Error(codes.PermissionDenied, "no source"), false},
		{"unauthenticated_fatal", status.Error(codes.Unauthenticated, "no token"), false},
		{"not_found_fatal", status.Error(codes.NotFound, "service moved"), false},
		{"non_grpc_eof", io.EOF, true},
		{"non_grpc_plain", errors.New("connection reset by peer"), true},
		{"nil_is_not_transient_or_anything", nil, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := isTransient(tc.err)
			if got != tc.want {
				t.Fatalf("isTransient(%v) = %v, want %v", tc.err, got, tc.want)
			}
		})
	}
}

func TestDefaultBackoff_DoublesUntilCap(t *testing.T) {
	prev := time.Duration(0)
	cap := 30 * time.Second
	for attempt := 0; attempt < 20; attempt++ {
		got := defaultBackoff(attempt)
		if got <= 0 {
			t.Fatalf("attempt=%d: got %v, want > 0", attempt, got)
		}
		if got > cap {
			t.Fatalf("attempt=%d: got %v, want <= %v", attempt, got, cap)
		}
		if attempt > 0 && got < prev {
			t.Fatalf("attempt=%d: got %v < prev %v (non-monotonic)", attempt, got, prev)
		}
		prev = got
	}

	if first := defaultBackoff(0); first > 500*time.Millisecond {
		t.Errorf("defaultBackoff(0) = %v, want a sub-second first retry", first)
	}
	if last := defaultBackoff(15); last != cap {
		t.Errorf("defaultBackoff(15) = %v, want %v (cap)", last, cap)
	}
}

type fakeStream struct {
	failSends   []error
	sendCalls   int
	sent        []*bnv1.SubmitRequest
	closeResp   *bnv1.SubmitResponse
	closeErr    error
	closeCalled bool
}

func (f *fakeStream) Send(req *bnv1.SubmitRequest) error {
	idx := f.sendCalls
	f.sendCalls++
	if idx < len(f.failSends) && f.failSends[idx] != nil {
		return f.failSends[idx]
	}
	f.sent = append(f.sent, req)
	return nil
}

func (f *fakeStream) CloseAndRecv() (*bnv1.SubmitResponse, error) {
	f.closeCalled = true
	if f.closeErr != nil {
		return nil, f.closeErr
	}
	if f.closeResp != nil {
		return f.closeResp, nil
	}
	return &bnv1.SubmitResponse{AcceptedCount: uint64(len(f.sent))}, nil
}

type streamScript struct {
	mu      sync.Mutex
	streams []*fakeStream
	opens   atomic.Int64
}

func (s *streamScript) factory(_ context.Context) (submitStream, context.CancelFunc, error) {
	idx := s.opens.Add(1) - 1
	s.mu.Lock()
	defer s.mu.Unlock()
	if int(idx) >= len(s.streams) {
		return nil, nil, errors.New("streamScript: no fakeStream programmed for this open")
	}
	st := s.streams[idx]
	return st, func() {}, nil
}

func nopBackoff(int) time.Duration { return 0 }

func TestGrpcSubmitSink_RetryAfterTransient(t *testing.T) {
	transient := status.Error(codes.Unavailable, "server briefly down")
	script := &streamScript{streams: []*fakeStream{
		{failSends: []error{transient}},
		{},
	}}
	sink, err := newGrpcSubmitSink(context.Background(), script.factory, time.Second, 3, nopBackoff)
	if err != nil {
		t.Fatalf("newGrpcSubmitSink: %v", err)
	}
	if err := sink.Submit(context.Background(), &bnv1.Bundle{Pubkey: []byte("k")}); err != nil {
		t.Fatalf("Submit: %v", err)
	}
	if script.opens.Load() != 2 {
		t.Errorf("opens = %d, want 2 (initial + 1 reopen)", script.opens.Load())
	}
	if got := len(script.streams[1].sent); got != 1 {
		t.Errorf("second stream recorded %d sends, want 1", got)
	}
}

func TestGrpcSubmitSink_ExhaustsMaxRetries(t *testing.T) {
	transient := status.Error(codes.Unavailable, "perm down")
	script := &streamScript{streams: []*fakeStream{
		{failSends: []error{transient}},
		{failSends: []error{transient}},
		{failSends: []error{transient}},
		{failSends: []error{transient}},
	}}
	sink, err := newGrpcSubmitSink(context.Background(), script.factory, time.Second, 2, nopBackoff)
	if err != nil {
		t.Fatalf("newGrpcSubmitSink: %v", err)
	}
	err = sink.Submit(context.Background(), &bnv1.Bundle{Pubkey: []byte("k")})
	if err == nil {
		t.Fatal("expected error after exhausting retries, got nil")
	}
	if script.opens.Load() != 3 {
		t.Errorf("opens = %d, want 3 (1 initial + 2 retries)", script.opens.Load())
	}
}

func TestGrpcSubmitSink_FatalShortCircuits(t *testing.T) {
	fatal := status.Error(codes.InvalidArgument, "bad bundle shape")
	script := &streamScript{streams: []*fakeStream{
		{failSends: []error{fatal}},
		{},
	}}
	sink, err := newGrpcSubmitSink(context.Background(), script.factory, time.Second, 5, nopBackoff)
	if err != nil {
		t.Fatalf("newGrpcSubmitSink: %v", err)
	}
	err = sink.Submit(context.Background(), &bnv1.Bundle{Pubkey: []byte("k")})
	if err == nil {
		t.Fatal("expected fatal error, got nil")
	}
	if script.opens.Load() != 1 {
		t.Errorf("opens = %d, want 1 (fatal should not reopen)", script.opens.Load())
	}
}

func TestGrpcSubmitSink_NonGrpcErrorRetries(t *testing.T) {
	script := &streamScript{streams: []*fakeStream{
		{failSends: []error{io.EOF}},
		{},
	}}
	sink, err := newGrpcSubmitSink(context.Background(), script.factory, time.Second, 3, nopBackoff)
	if err != nil {
		t.Fatalf("newGrpcSubmitSink: %v", err)
	}
	if err := sink.Submit(context.Background(), &bnv1.Bundle{Pubkey: []byte("k")}); err != nil {
		t.Fatalf("Submit: %v", err)
	}
	if got := len(script.streams[1].sent); got != 1 {
		t.Errorf("recovered stream got %d sends, want 1", got)
	}
}

func TestGrpcSubmitSink_HappyPath(t *testing.T) {
	script := &streamScript{streams: []*fakeStream{{}}}
	sink, err := newGrpcSubmitSink(context.Background(), script.factory, time.Second, 3, nopBackoff)
	if err != nil {
		t.Fatalf("newGrpcSubmitSink: %v", err)
	}
	if err := sink.Submit(context.Background(), &bnv1.Bundle{Pubkey: []byte("A")}); err != nil {
		t.Fatalf("Submit A: %v", err)
	}
	if err := sink.Submit(context.Background(), &bnv1.Bundle{Pubkey: []byte("B")}); err != nil {
		t.Fatalf("Submit B: %v", err)
	}
	if err := sink.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if got := len(script.streams[0].sent); got != 2 {
		t.Errorf("happy path sent %d bundles, want 2", got)
	}
	if !script.streams[0].closeCalled {
		t.Errorf("Close did not call CloseAndRecv on the stream")
	}
}
