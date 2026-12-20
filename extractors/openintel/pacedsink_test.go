package openintel

import (
	"context"
	"errors"
	"testing"

	bnv1 "bn/schemas/gen/go/biased_nonces/v1"

	"openintel_extractor/pace"
)

func TestWrappedSink_CheckpointErrorPropagates(t *testing.T) {
	rejecting := &RecordingSubmitSink{}
	rejecting.SetCheckpointErr(errors.New("server rejected 2 bundle(s)"))
	wrapped := NewMetrics().WrapSink(NewPacedSink(pace.NewPacer(1e9), nil, rejecting))
	if err := wrapped.Checkpoint(); err == nil {
		t.Fatal("Checkpoint rejection must propagate through metricsSink(pacedSink(...)); a dropped forward would re-hide server rejections")
	}
}

type grantAllStore struct{}

func (grantAllStore) Lease(want uint64) (pace.Lease, error) {
	return pace.Lease{Granted: want, Rate: 1e9}, nil
}

type fatalStore struct{}

func (fatalStore) Lease(uint64) (pace.Lease, error) {
	return pace.Lease{}, &pace.StoreError{Fatal: true, Msg: "boom"}
}

func bundle(tag byte) *bnv1.Bundle {
	return &bnv1.Bundle{Pubkey: []byte{tag}, Source: "dnssec"}
}

func TestNewPacedSink_BothNilReturnsInnerUnchanged(t *testing.T) {
	inner := &RecordingSubmitSink{}
	got := NewPacedSink(nil, nil, inner)
	if got != SubmitSink(inner) {
		t.Fatalf("both pacers nil must return the inner sink unchanged, got %T", got)
	}
}

func TestPacedSink_DelegatesStreamInOrder(t *testing.T) {
	local := pace.NewPacer(1e9)
	shared := pace.NewSharedPacer(grantAllStore{}, pace.NewRealTimer(), pace.FailClosed, pace.NoopSink{})
	inner := &RecordingSubmitSink{}
	sink := NewPacedSink(local, shared, inner)

	tags := []byte{1, 2, 3, 4, 5}
	for _, tag := range tags {
		if err := sink.Submit(context.Background(), bundle(tag)); err != nil {
			t.Fatalf("submit %d: %v", tag, err)
		}
	}
	if err := sink.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}

	got := inner.Bundles()
	if len(got) != len(tags) {
		t.Fatalf("inner saw %d bundles, want %d", len(got), len(tags))
	}
	for i, tag := range tags {
		if len(got[i].Pubkey) != 1 || got[i].Pubkey[0] != tag {
			t.Fatalf("bundle %d out of order: got pubkey %v, want [%d]", i, got[i].Pubkey, tag)
		}
	}
}

func TestPacedSink_SharedFatalFailsLoud(t *testing.T) {
	shared := pace.NewSharedPacer(fatalStore{}, pace.NewRealTimer(), pace.FailClosed, pace.NoopSink{})
	inner := &RecordingSubmitSink{}
	sink := NewPacedSink(nil, shared, inner)

	err := sink.Submit(context.Background(), bundle(1))
	if err == nil {
		t.Fatal("fatal shared-pot error must fail loud out of Submit")
	}
	var se *pace.StoreError
	if !errors.As(err, &se) || !se.Fatal {
		t.Fatalf("want a wrapped fatal StoreError, got %v", err)
	}
	if n := len(inner.Bundles()); n != 0 {
		t.Fatalf("inner must not receive the Bundle when the pot fails, got %d", n)
	}
}
