package seed_test

import (
	"context"
	"testing"

	"bn/internal/seed"
)

func truncateSources(t *testing.T) {
	t.Helper()
	if _, err := pool.Exec(context.Background(), "TRUNCATE bn.sources CASCADE"); err != nil {
		t.Fatalf("truncate sources: %v", err)
	}
}

func TestLoadSourcesInsertsRow(t *testing.T) {
	truncateSources(t)
	ctx := context.Background()
	data := []byte(`[{"name":"bitcoin","normalized":true,"description":"ECDSA + Schnorr on secp256k1"}]`)

	res, err := seed.LoadSources(ctx, pool, data)
	if err != nil {
		t.Fatalf("LoadSources: %v", err)
	}
	if res.Inserted != 1 || res.Existed != 0 {
		t.Fatalf("result = %+v, want Inserted=1 Existed=0", res)
	}

	var normalized bool
	var description string
	if err := pool.QueryRow(ctx,
		"SELECT normalized, description FROM bn.sources WHERE source=$1", "bitcoin",
	).Scan(&normalized, &description); err != nil {
		t.Fatalf("read back bitcoin: %v", err)
	}
	if !normalized || description != "ECDSA + Schnorr on secp256k1" {
		t.Fatalf("row = (normalized=%t, desc=%q), want (true, ECDSA + Schnorr on secp256k1)", normalized, description)
	}
}

func TestLoadSourcesRejectsMissingNormalized(t *testing.T) {
	truncateSources(t)
	ctx := context.Background()
	data := []byte(`[{"name":"bitcoin","description":"no normalized flag"}]`)

	if _, err := seed.LoadSources(ctx, pool, data); err == nil {
		t.Fatalf("LoadSources with missing normalized: want error, got nil")
	}
	var n int
	if err := pool.QueryRow(ctx, "SELECT count(*) FROM bn.sources").Scan(&n); err != nil {
		t.Fatalf("count: %v", err)
	}
	if n != 0 {
		t.Fatalf("rows after rejected load = %d, want 0", n)
	}
}

func TestLoadSourcesIdempotent(t *testing.T) {
	truncateSources(t)
	ctx := context.Background()
	data := []byte(`[{"name":"bitcoin","normalized":true,"description":"x"},
	                 {"name":"dnssec","normalized":false,"description":"y"}]`)

	first, err := seed.LoadSources(ctx, pool, data)
	if err != nil {
		t.Fatalf("first LoadSources: %v", err)
	}
	if first.Inserted != 2 || first.Existed != 0 {
		t.Fatalf("first = %+v, want Inserted=2 Existed=0", first)
	}

	second, err := seed.LoadSources(ctx, pool, data)
	if err != nil {
		t.Fatalf("second LoadSources: %v", err)
	}
	if second.Inserted != 0 || second.Existed != 2 {
		t.Fatalf("second = %+v, want Inserted=0 Existed=2", second)
	}
}

func TestLoadSourcesRejectsNormalizedConflict(t *testing.T) {
	truncateSources(t)
	ctx := context.Background()
	if _, err := seed.LoadSources(ctx, pool, []byte(`[{"name":"bitcoin","normalized":true}]`)); err != nil {
		t.Fatalf("seed bitcoin: %v", err)
	}
	if _, err := seed.LoadSources(ctx, pool, []byte(`[{"name":"bitcoin","normalized":false}]`)); err == nil {
		t.Fatalf("flipping bitcoin's normalized flag: want error, got nil")
	}
}
