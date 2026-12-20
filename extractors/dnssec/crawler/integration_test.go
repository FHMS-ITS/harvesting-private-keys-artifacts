//go:build integration

package main

import (
	"bytes"
	"context"
	"io"
	"net"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	bnv1 "bn/schemas/gen/go/biased_nonces/v1"

	"google.golang.org/grpc"
)

type capturingIngestServer struct {
	bnv1.UnimplementedIngestServiceServer
	mu       sync.Mutex
	streams  int
	requests []*bnv1.SubmitRequest
}

func (s *capturingIngestServer) SubmitStream(stream grpc.ClientStreamingServer[bnv1.SubmitRequest, bnv1.SubmitResponse]) error {
	s.mu.Lock()
	s.streams++
	s.mu.Unlock()
	for {
		req, err := stream.Recv()
		if err == io.EOF {
			s.mu.Lock()
			accepted := uint64(len(s.requests))
			s.mu.Unlock()
			return stream.SendAndClose(&bnv1.SubmitResponse{AcceptedCount: accepted})
		}
		if err != nil {
			return err
		}
		s.mu.Lock()
		s.requests = append(s.requests, req)
		s.mu.Unlock()
	}
}

func (s *capturingIngestServer) snapshot() []*bnv1.SubmitRequest {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]*bnv1.SubmitRequest, len(s.requests))
	copy(out, s.requests)
	return out
}

func (s *capturingIngestServer) streamCount() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.streams
}

func signatureWidthFor(c bnv1.Curve) int {
	switch c {
	case bnv1.Curve_CURVE_SECP256R1:
		return 32
	case bnv1.Curve_CURVE_SECP384R1:
		return 48
	default:
		return 0
	}
}

func tryCrawlZone(t *testing.T, zone string) (int, *capturingIngestServer, string) {
	t.Helper()
	lis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	addr := lis.Addr().String()

	srv := grpc.NewServer()
	captured := &capturingIngestServer{}
	bnv1.RegisterIngestServiceServer(srv, captured)
	serverDone := make(chan struct{})
	go func() {
		_ = srv.Serve(lis)
		close(serverDone)
	}()
	t.Cleanup(func() {
		srv.GracefulStop()
		<-serverDone
	})

	tmp := t.TempDir()
	inputPath := filepath.Join(tmp, "domains.txt")
	if err := os.WriteFile(inputPath, []byte(zone+"\n"), 0o644); err != nil {
		t.Fatalf("write input: %v", err)
	}
	stateDir := filepath.Join(tmp, "state")

	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()

	var logBuf bytes.Buffer
	args := []string{
		"--input", inputPath,
		"--state-dir", stateDir,
		"--api-addr", addr,
		"--concurrency", "4",
		"--checkpoint-every", "1",
		"--bundle-idle", "1s",
		"--grpc-submit-timeout", "10s",
		"--reconnect-max-retries", "1",
	}
	if err := runCrawl(ctx, args, &logBuf); err != nil {
		t.Fatalf("runCrawl(%s): %v\nlog:\n%s", zone, err, logBuf.String())
	}
	return len(captured.snapshot()), captured, logBuf.String()
}

func TestIntegration_CrawlsRealDnssecZone(t *testing.T) {
	candidates := []string{"iana.org", "internetsociety.org", "cloudflare.com"}

	for _, zone := range candidates {
		got, captured, logs := tryCrawlZone(t, zone)
		if got == 0 {
			t.Logf("zone %s produced 0 Bundles; trying next.\nlog:\n%s", zone, logs)
			continue
		}

		sawSupportedCurve := false
		for _, r := range captured.snapshot() {
			if r.Bundle == nil {
				t.Errorf("nil Bundle in SubmitRequest")
				continue
			}
			if r.Bundle.Source != "dnssec" {
				t.Errorf("bundle.source = %q, want %q", r.Bundle.Source, "dnssec")
			}
			if r.Bundle.Algo != bnv1.Algo_ALGO_ECDSA {
				t.Errorf("bundle.algo = %v, want ALGO_ECDSA", r.Bundle.Algo)
			}
			switch r.Bundle.Curve {
			case bnv1.Curve_CURVE_SECP256R1, bnv1.Curve_CURVE_SECP384R1:
				sawSupportedCurve = true
			default:
				t.Errorf("bundle.curve = %v, want SECP256R1 or SECP384R1", r.Bundle.Curve)
			}
			if r.SubmissionId == "" {
				t.Errorf("bundle missing submission_id")
			}
			if r.Bundle.PubkeyMetadata["zone"] == "" {
				t.Errorf("bundle.pubkey_metadata[zone] is empty")
			}
			if r.Bundle.PubkeyMetadata["algorithm"] == "" {
				t.Errorf("bundle.pubkey_metadata[algorithm] is empty")
			}
			want := signatureWidthFor(r.Bundle.Curve)
			for i, sig := range r.Bundle.Signatures {
				if want > 0 {
					if len(sig.MsgHash) != want {
						t.Errorf("sig[%d] msg_hash width = %d, want %d", i, len(sig.MsgHash), want)
					}
					if len(sig.R) != want || len(sig.S) != want {
						t.Errorf("sig[%d] r/s width = %d/%d, want %d", i, len(sig.R), len(sig.S), want)
					}
				}
			}
		}
		if !sawSupportedCurve {
			t.Fatalf("no Bundle had a supported curve across %d submissions for %s", got, zone)
		}
		t.Logf("captured %d Bundle(s) across %d stream(s) for zone %s", got, captured.streamCount(), zone)
		return
	}
	t.Fatalf("no zone produced any Bundle; integration smoke failed across %v", candidates)
}
