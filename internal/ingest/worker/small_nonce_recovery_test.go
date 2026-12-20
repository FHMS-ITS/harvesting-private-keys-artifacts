package worker_test

import (
	"context"
	"log/slog"
	"math/big"
	"os"
	"testing"

	"github.com/prometheus/client_golang/prometheus"

	"bn/internal/cache"
	"bn/internal/curve"
	"bn/internal/ingest/worker"
	"bn/internal/registry"
	"bn/internal/smallnonce"
	"bn/internal/testsig"
	v1 "bn/schemas/gen/go/biased_nonces/v1"
)

func newSmallNonceWorker(t *testing.T, source string, m *worker.Metrics) *worker.Worker {
	t.Helper()
	ctx := context.Background()
	if err := testRegistry.DeleteAll(); err != nil {
		t.Fatalf("reset registry: %v", err)
	}
	for _, tbl := range []string{"bn.key_break_class", "bn.keys", "bn.signatures", "bn.pubkeys", "bn.attack_params", "bn.sources"} {
		if _, err := pool.Exec(ctx, "TRUNCATE "+tbl+" CASCADE"); err != nil {
			t.Fatalf("reset %s: %v", tbl, err)
		}
	}
	if _, err := pool.Exec(ctx,
		"INSERT INTO bn.sources (source, normalized) VALUES ($1, false)", source); err != nil {
		t.Fatalf("seed source: %v", err)
	}
	pg := newTestStore()
	pg.UseSmallNonceRecovery(smallnonce.RecoverFunc())
	enableAllTargeting(t, pg, source)
	sources := cache.NewSources(pg.LoadSources)
	if err := sources.Refresh(ctx); err != nil {
		t.Fatalf("sources refresh: %v", err)
	}
	return worker.New(pg, sources, slog.New(slog.NewTextHandler(os.Stderr, nil)), m)
}

func TestHandleInlineSmallNonceRecoveryCountsMetric(t *testing.T) {
	ctx := context.Background()
	reg := prometheus.NewRegistry()
	m := worker.NewMetrics(reg)
	w := newSmallNonceWorker(t, "bitcoin", m)

	small := testsig.ECDSANonceKey(t, 0x5A11, 5, 1)
	if err := testRegistry.SeedSmallNonces([]registry.SmallNoncePoint{
		{Curve: int16(v1.Curve_CURVE_SECP256K1), R: small.Sig.R, K: 5},
	}); err != nil {
		t.Fatalf("seed small-nonce: %v", err)
	}

	b := &v1.Bundle{
		Pubkey: small.Pubkey,
		Curve:  v1.Curve_CURVE_SECP256K1, Algo: v1.Algo_ALGO_ECDSA, Source: "bitcoin",
		Signatures: []*v1.Signature{{R: small.Sig.R, S: small.Sig.S, MsgHash: small.Sig.MsgHash}},
	}
	if err := w.Handle(ctx, marshal(t, b)); err != nil {
		t.Fatalf("Handle: %v", err)
	}
	if v := workerCounterValue(t, reg, "bn_small_nonce_recovered_total", map[string]string{}); v != 1 {
		t.Errorf("bn_small_nonce_recovered_total = %v, want 1 (inline small-nonce recovery, rec==nil)", v)
	}
}

func TestHandleSmallNonceOverridesDupNonceMetric(t *testing.T) {
	ctx := context.Background()
	reg := prometheus.NewRegistry()
	m := worker.NewMetrics(reg)
	w := newSmallNonceWorker(t, "bitcoin", m)

	c := curve.Secp256k1
	d := testScalar(c, 0x5A13)
	b := dupNonceBundle(c, "bitcoin", d, big.NewInt(5), big.NewInt(1), big.NewInt(2))
	if err := testRegistry.SeedSmallNonces([]registry.SmallNoncePoint{
		{Curve: int16(v1.Curve_CURVE_SECP256K1), R: b.Signatures[0].R, K: 5},
	}); err != nil {
		t.Fatalf("seed small-nonce: %v", err)
	}
	if err := w.Handle(ctx, marshal(t, b)); err != nil {
		t.Fatalf("Handle: %v", err)
	}
	if v := workerCounterValue(t, reg, "bn_small_nonce_recovered_total", map[string]string{}); v != 1 {
		t.Errorf("bn_small_nonce_recovered_total = %v, want 1 (store overrode dup-nonce to small-nonce)", v)
	}
}
