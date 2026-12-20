package main

import (
	"context"
	"errors"
	"testing"

	bnv1 "bn/schemas/gen/go/biased_nonces/v1"
)

func TestRecordingSubmitSink_CapturesBundles(t *testing.T) {
	r := &RecordingSubmitSink{}
	ctx := context.Background()

	a := &bnv1.Bundle{Source: "dnssec", Pubkey: []byte("A")}
	b := &bnv1.Bundle{Source: "dnssec", Pubkey: []byte("B")}
	if err := r.Submit(ctx, a); err != nil {
		t.Fatal(err)
	}
	if err := r.Submit(ctx, b); err != nil {
		t.Fatal(err)
	}
	got := r.Bundles()
	if len(got) != 2 {
		t.Fatalf("got %d bundles, want 2", len(got))
	}
	if string(got[0].Pubkey) != "A" || string(got[1].Pubkey) != "B" {
		t.Errorf("captured order wrong: %x then %x", got[0].Pubkey, got[1].Pubkey)
	}
}

func TestRecordingSubmitSink_SubmitErrSurfaces(t *testing.T) {
	r := &RecordingSubmitSink{}
	r.SetSubmitErr(errors.New("server unavailable"))
	if err := r.Submit(context.Background(), &bnv1.Bundle{}); err == nil {
		t.Fatal("expected error, got nil")
	}
	if got := r.Bundles(); len(got) != 0 {
		t.Errorf("error case should not record: got %d", len(got))
	}
}

func TestRecordingSubmitSink_CloseIdempotenceGuard(t *testing.T) {
	r := &RecordingSubmitSink{}
	if err := r.Close(); err != nil {
		t.Fatalf("first Close: %v", err)
	}
	if err := r.Close(); err == nil {
		t.Fatal("second Close should refuse, got nil")
	}
}

func TestRecordingSubmitSink_CloseErr(t *testing.T) {
	r := &RecordingSubmitSink{}
	r.SetCloseErr(errors.New("server reported 1 rejected"))
	if err := r.Close(); err == nil {
		t.Fatal("expected close error, got nil")
	}
}
