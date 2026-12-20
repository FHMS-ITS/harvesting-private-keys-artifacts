package openintel

import (
	"context"
	"encoding/hex"
	"testing"
	"time"

	bnv1 "bn/schemas/gen/go/biased_nonces/v1"
)

func TestSigMetadata_StampsMessageHexForEdDSA(t *testing.T) {
	prov := sigProvenance{name: "example.com.", typeCovered: "A"}
	m := []byte("openintel signed message M")
	md := sigMetadata(prov, m)
	if got, want := md["m"], hex.EncodeToString(m); got != want {
		t.Fatalf("m = %q, want %q", got, want)
	}
	if md["name"] != "example.com." || md["type_covered"] != "A" {
		t.Fatalf("provenance keys wrong: %v", md)
	}
	if _, ok := sigMetadata(prov, nil)["m"]; ok {
		t.Fatal("m must be absent for a nil (ECDSA) message")
	}
}

func runWithSink(t *testing.T, sink SubmitSink) Stats {
	t.Helper()
	pf := openFixture(t)
	sub := newSubmitter(context.Background(), sink, defaultMaxSigsPerBundle)
	e := newEngine(sub.onSig, true)
	stats, err := e.run(context.Background(), pf)
	if err != nil {
		t.Fatalf("engine.run: %v", err)
	}
	if err := sub.close(); err != nil {
		t.Fatalf("submitter.close: %v", err)
	}
	return stats
}

func TestSubmitter_RecordingSink_BundleShape(t *testing.T) {
	rec := &RecordingSubmitSink{}
	stats := runWithSink(t, rec)

	bundles := rec.Bundles()
	if len(bundles) == 0 {
		t.Fatal("no bundles submitted")
	}

	total := 0
	sawEd25519 := false
	for i, b := range bundles {
		if len(b.Pubkey) == 0 {
			t.Fatalf("bundle %d: empty pubkey", i)
		}
		if len(b.Signatures) == 0 {
			t.Fatalf("bundle %d: zero signatures", i)
		}
		if b.Source != "dnssec" {
			t.Errorf("bundle %d: source = %q, want dnssec", i, b.Source)
		}
		total += len(b.Signatures)

		switch b.Curve {
		case bnv1.Curve_CURVE_SECP256R1:
			if b.Algo != bnv1.Algo_ALGO_ECDSA {
				t.Errorf("bundle %d: P-256 with algo %v", i, b.Algo)
			}
			if len(b.Pubkey) != 33 {
				t.Errorf("bundle %d: P-256 pubkey len = %d, want 33", i, len(b.Pubkey))
			}
			checkSigWidths(t, i, b, 32)
		case bnv1.Curve_CURVE_SECP384R1:
			if b.Algo != bnv1.Algo_ALGO_ECDSA {
				t.Errorf("bundle %d: P-384 with algo %v", i, b.Algo)
			}
			if len(b.Pubkey) != 49 {
				t.Errorf("bundle %d: P-384 pubkey len = %d, want 49", i, len(b.Pubkey))
			}
			checkSigWidths(t, i, b, 48)
		case bnv1.Curve_CURVE_EDWARDS25519:
			sawEd25519 = true
			if b.Algo != bnv1.Algo_ALGO_EDDSA {
				t.Errorf("bundle %d: Ed25519 with algo %v", i, b.Algo)
			}
			if len(b.Pubkey) != 32 {
				t.Errorf("bundle %d: Ed25519 pubkey len = %d, want 32", i, len(b.Pubkey))
			}
			checkSigWidths(t, i, b, 32)
		case bnv1.Curve_CURVE_EDWARDS448:
			if b.Algo != bnv1.Algo_ALGO_EDDSA {
				t.Errorf("bundle %d: Ed448 with algo %v", i, b.Algo)
			}
			if len(b.Pubkey) != 57 {
				t.Errorf("bundle %d: Ed448 pubkey len = %d, want 57", i, len(b.Pubkey))
			}
			checkSigWidths(t, i, b, 57)
		default:
			t.Errorf("bundle %d: unexpected curve %v", i, b.Curve)
		}
	}

	if total != stats.Submitted {
		t.Errorf("bundled sigs = %d, want Submitted = %d", total, stats.Submitted)
	}
	if total != 239 {
		t.Errorf("bundled sigs = %d, want 239", total)
	}
	if !sawEd25519 {
		t.Error("expected at least one Ed25519 bundle (fixture has alg-15 sigs)")
	}
}

func checkSigWidths(t *testing.T, bundleIdx int, b *bnv1.Bundle, w int) {
	t.Helper()
	for j, s := range b.Signatures {
		if len(s.R) != w || len(s.S) != w || len(s.MsgHash) != w {
			t.Errorf("bundle %d sig %d: widths R=%d S=%d H=%d, want %d", bundleIdx, j, len(s.R), len(s.S), len(s.MsgHash), w)
		}
	}
}

func TestSubmitter_CountingSink_DryRunTalliesMatchLive(t *testing.T) {
	rec := &RecordingSubmitSink{}
	liveStats := runWithSink(t, rec)
	liveSigs := 0
	for _, b := range rec.Bundles() {
		liveSigs += len(b.Signatures)
	}

	cs := &CountingSink{}
	dryStats := runWithSink(t, cs)

	if cs.Sigs() != liveSigs {
		t.Errorf("dry-run Sigs = %d, want %d (live)", cs.Sigs(), liveSigs)
	}
	if cs.Bundles() != len(rec.Bundles()) {
		t.Errorf("dry-run Bundles = %d, want %d (live)", cs.Bundles(), len(rec.Bundles()))
	}
	if cs.Sigs() != dryStats.Submitted || dryStats.Submitted != liveStats.Submitted {
		t.Errorf("Submitted mismatch: dry=%d live=%d counting=%d", dryStats.Submitted, liveStats.Submitted, cs.Sigs())
	}
}

type fakeStream struct {
	resp    *bnv1.SubmitResponse
	recvErr error
}

func (f *fakeStream) Send(*bnv1.SubmitRequest) error { return nil }
func (f *fakeStream) CloseAndRecv() (*bnv1.SubmitResponse, error) {
	return f.resp, f.recvErr
}

func TestGrpcSubmitSink_RejectedCountIsLoud(t *testing.T) {
	factory := func(context.Context) (submitStream, context.CancelFunc, error) {
		return &fakeStream{resp: &bnv1.SubmitResponse{RejectedCount: 2, ErrorMessage: "bad curve"}}, func() {}, nil
	}
	g, err := newGrpcSubmitSink(context.Background(), factory, time.Second, 0, defaultBackoff)
	if err != nil {
		t.Fatalf("newGrpcSubmitSink: %v", err)
	}
	if err := g.Submit(context.Background(), &bnv1.Bundle{}); err != nil {
		t.Fatalf("Submit: %v", err)
	}
	err = g.Close()
	if err == nil {
		t.Fatal("Close() returned nil despite rejected_count = 2; rejection must be loud")
	}
}

func TestGrpcSubmitSink_CheckpointRejectedIsLoud(t *testing.T) {
	factory := func(context.Context) (submitStream, context.CancelFunc, error) {
		return &fakeStream{resp: &bnv1.SubmitResponse{RejectedCount: 2, ErrorMessage: "bad curve"}}, func() {}, nil
	}
	g, err := newGrpcSubmitSink(context.Background(), factory, time.Second, 0, defaultBackoff)
	if err != nil {
		t.Fatalf("newGrpcSubmitSink: %v", err)
	}
	if err := g.Submit(context.Background(), &bnv1.Bundle{}); err != nil {
		t.Fatalf("Submit: %v", err)
	}
	if err := g.Checkpoint(); err == nil {
		t.Fatal("Checkpoint() returned nil despite rejected_count = 2; rejection must be loud")
	}
}

func TestGrpcSubmitSink_CheckpointConfirmsAndReopens(t *testing.T) {
	var opens int
	factory := func(context.Context) (submitStream, context.CancelFunc, error) {
		opens++
		return &fakeStream{resp: &bnv1.SubmitResponse{AcceptedCount: 1}}, func() {}, nil
	}
	g, err := newGrpcSubmitSink(context.Background(), factory, time.Second, 0, defaultBackoff)
	if err != nil {
		t.Fatalf("newGrpcSubmitSink: %v", err)
	}
	opensAfterOpen := opens

	if err := g.Submit(context.Background(), &bnv1.Bundle{}); err != nil {
		t.Fatalf("Submit(file1): %v", err)
	}
	if err := g.Checkpoint(); err != nil {
		t.Fatalf("Checkpoint(file1): %v", err)
	}
	if err := g.Submit(context.Background(), &bnv1.Bundle{}); err != nil {
		t.Fatalf("Submit(file2): %v", err)
	}
	if opens <= opensAfterOpen {
		t.Errorf("expected a fresh stream reopened for file 2; opens stayed at %d", opens)
	}
	if err := g.Checkpoint(); err != nil {
		t.Fatalf("Checkpoint(file2): %v", err)
	}
	if err := g.Close(); err != nil {
		t.Fatalf("Close after checkpoints: %v", err)
	}
}

func TestGrpcSubmitSink_CleanCloseSucceeds(t *testing.T) {
	factory := func(context.Context) (submitStream, context.CancelFunc, error) {
		return &fakeStream{resp: &bnv1.SubmitResponse{AcceptedCount: 1}}, func() {}, nil
	}
	g, err := newGrpcSubmitSink(context.Background(), factory, time.Second, 0, defaultBackoff)
	if err != nil {
		t.Fatalf("newGrpcSubmitSink: %v", err)
	}
	if err := g.Submit(context.Background(), &bnv1.Bundle{}); err != nil {
		t.Fatalf("Submit: %v", err)
	}
	if err := g.Close(); err != nil {
		t.Fatalf("clean Close: %v", err)
	}
}

type blockingStream struct {
	started  chan struct{}
	release  chan struct{}
	finished chan struct{}
	resp     *bnv1.SubmitResponse
}

func (b *blockingStream) Send(*bnv1.SubmitRequest) error {
	close(b.started)
	<-b.release
	close(b.finished)
	return nil
}

func (b *blockingStream) CloseAndRecv() (*bnv1.SubmitResponse, error) { return b.resp, nil }

func TestGrpcSubmitSink_SendGoroutineDoesNotRaceStreamTeardown(t *testing.T) {
	bs := &blockingStream{
		started:  make(chan struct{}),
		release:  make(chan struct{}),
		finished: make(chan struct{}),
		resp:     &bnv1.SubmitResponse{AcceptedCount: 1},
	}
	factory := func(context.Context) (submitStream, context.CancelFunc, error) {
		return bs, func() {}, nil
	}
	g, err := newGrpcSubmitSink(context.Background(), factory, 20*time.Millisecond, 0, defaultBackoff)
	if err != nil {
		t.Fatalf("newGrpcSubmitSink: %v", err)
	}

	submitErr := make(chan error, 1)
	go func() { submitErr <- g.Submit(context.Background(), &bnv1.Bundle{}) }()

	<-bs.started
	if err := <-submitErr; err == nil {
		t.Fatal("Submit: expected a send-deadline timeout error, got nil")
	}
	close(bs.release)
	<-bs.finished
}
