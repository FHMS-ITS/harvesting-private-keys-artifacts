package main

import (
	"context"
	"net"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/health"
	healthgrpc "google.golang.org/grpc/health/grpc_health_v1"
)

func TestProbeHealth(t *testing.T) {
	lis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	gs := grpc.NewServer()
	hs := health.NewServer()
	healthgrpc.RegisterHealthServer(gs, hs)
	hs.SetServingStatus("", healthgrpc.HealthCheckResponse_SERVING)
	go func() { _ = gs.Serve(lis) }()
	t.Cleanup(gs.Stop)
	addr := lis.Addr().String()

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()

	if err := probeHealth(ctx, addr); err != nil {
		t.Fatalf("probeHealth against a SERVING server = %v, want nil", err)
	}

	hs.SetServingStatus("", healthgrpc.HealthCheckResponse_NOT_SERVING)
	if err := probeHealth(ctx, addr); err == nil {
		t.Fatal("probeHealth against a NOT_SERVING server = nil, want error")
	}

	if err := probeHealth(ctx, "127.0.0.1:1"); err == nil {
		t.Fatal("probeHealth against an unreachable address = nil, want error")
	}
}
