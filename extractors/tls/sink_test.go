package main

import (
	"context"
	"errors"
	"testing"
	"time"

	bnv1 "bn/schemas/gen/go/biased_nonces/v1"
	"producer"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

func testBundle() *bnv1.Bundle {
	return &bnv1.Bundle{
		Pubkey: []byte("AAAA"),
		Curve:  bnv1.Curve_CURVE_SECP256R1,
		Algo:   bnv1.Algo_ALGO_ECDSA,
		Source: tlsSourceName,
		Signatures: []*bnv1.Signature{
			{MsgHash: []byte{1}, R: []byte{2}, S: []byte{3}},
		},
	}
}

func noBackoff(int) time.Duration { return 0 }

func TestRecordingSubmitSink(t *testing.T) {
	r := &producer.RecordingSubmitSink{}
	if err := r.Submit(context.Background(), testBundle()); err != nil {
		t.Fatal(err)
	}
	if len(r.Bundles()) != 1 {
		t.Fatalf("expected 1 recorded bundle, got %d", len(r.Bundles()))
	}
	if err := r.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestGrpcBatchSink_submitsAndCountsAccepted(t *testing.T) {
	var calls int
	submit := func(_ context.Context, req *bnv1.SubmitRequest) (*bnv1.SubmitResponse, error) {
		calls++
		if req.Bundle == nil || req.SubmissionId == "" {
			t.Errorf("request missing bundle or submission id: %+v", req)
		}
		return &bnv1.SubmitResponse{AcceptedCount: 1}, nil
	}
	s, err := newGrpcBatchSink(submit, time.Second, 3, noBackoff)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Submit(context.Background(), testBundle()); err != nil {
		t.Fatalf("Submit: %v", err)
	}
	if calls != 1 {
		t.Fatalf("expected 1 call, got %d", calls)
	}
}

func TestGrpcBatchSink_retriesTransient(t *testing.T) {
	var calls int
	submit := func(_ context.Context, _ *bnv1.SubmitRequest) (*bnv1.SubmitResponse, error) {
		calls++
		if calls < 3 {
			return nil, status.Error(codes.Unavailable, "server restarting")
		}
		return &bnv1.SubmitResponse{AcceptedCount: 1}, nil
	}
	s, _ := newGrpcBatchSink(submit, time.Second, 5, noBackoff)
	if err := s.Submit(context.Background(), testBundle()); err != nil {
		t.Fatalf("Submit after transient retries: %v", err)
	}
	if calls != 3 {
		t.Fatalf("expected 3 calls (2 transient + 1 ok), got %d", calls)
	}
}

func TestGrpcBatchSink_fatalCodeNoRetry(t *testing.T) {
	var calls int
	submit := func(_ context.Context, _ *bnv1.SubmitRequest) (*bnv1.SubmitResponse, error) {
		calls++
		return nil, status.Error(codes.InvalidArgument, "bad bundle")
	}
	s, _ := newGrpcBatchSink(submit, time.Second, 5, noBackoff)
	if err := s.Submit(context.Background(), testBundle()); err == nil {
		t.Fatal("expected fatal error, got nil")
	}
	if calls != 1 {
		t.Fatalf("fatal code must not retry, got %d calls", calls)
	}
}

func TestGrpcBatchSink_serverRejectionIsFatal(t *testing.T) {
	submit := func(_ context.Context, _ *bnv1.SubmitRequest) (*bnv1.SubmitResponse, error) {
		return &bnv1.SubmitResponse{RejectedCount: 1, ErrorMessage: "unregistered source"}, nil
	}
	s, _ := newGrpcBatchSink(submit, time.Second, 5, noBackoff)
	if err := s.Submit(context.Background(), testBundle()); err == nil {
		t.Fatal("expected error when the server rejects a bundle")
	}
}

func TestGrpcBatchSink_givesUpAfterMaxRetries(t *testing.T) {
	var calls int
	submit := func(_ context.Context, _ *bnv1.SubmitRequest) (*bnv1.SubmitResponse, error) {
		calls++
		return nil, status.Error(codes.Unavailable, "down")
	}
	s, _ := newGrpcBatchSink(submit, time.Second, 2, noBackoff)
	if err := s.Submit(context.Background(), testBundle()); err == nil {
		t.Fatal("expected give-up error after exhausting retries")
	}
	if calls != 3 {
		t.Fatalf("expected 3 attempts, got %d", calls)
	}
}

func TestGrpcBatchSink_closedRejectsSubmit(t *testing.T) {
	submit := func(_ context.Context, _ *bnv1.SubmitRequest) (*bnv1.SubmitResponse, error) {
		return &bnv1.SubmitResponse{AcceptedCount: 1}, nil
	}
	s, _ := newGrpcBatchSink(submit, time.Second, 1, noBackoff)
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	if err := s.Submit(context.Background(), testBundle()); err == nil {
		t.Fatal("expected error submitting on a closed sink")
	}
	if !errors.Is(s.Close(), errAlreadyClosed) {
		t.Fatal("double Close should report already-closed")
	}
}
