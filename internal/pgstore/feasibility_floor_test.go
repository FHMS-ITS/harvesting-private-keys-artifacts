package pgstore_test

import (
	"context"
	"testing"

	"bn/internal/pgstore"
	v1 "bn/schemas/gen/go/biased_nonces/v1"
)

func TestApplyIngestSkipsEnqueueForSingleSigKey(t *testing.T) {
	reset(t)
	resetSigs(t)
	s := newStore(t)
	ctx := context.Background()
	pubkey := []byte("floor-single-sig")
	keyID := keyIDOf(t, s, pubkey)

	if _, err := s.ApplyIngest(ctx, pgstore.IngestUpdate{
		Pubkey: pubkey, KeyID: keyID, Source: testSource, Normalized: false,
		Curve: v1.Curve_CURVE_SECP256K1, Algo: v1.Algo_ALGO_ECDSA, Sigs: realECDSASigs(t, 1),
	}); err != nil {
		t.Fatalf("ApplyIngest: %v", err)
	}
	if got := pendingScheduleCount(t); got != 0 {
		t.Fatalf("pending rows for a single-sig key = %d, want 0 (HNP needs >= 2 sigs)", got)
	}
}

func TestApplyIngestEnqueuesWhenKeyReachesTwoSigs(t *testing.T) {
	reset(t)
	resetSigs(t)
	s := newStore(t)
	ctx := context.Background()
	pubkey := []byte("floor-crosses-two")
	keyID := keyIDOf(t, s, pubkey)

	if _, err := s.ApplyIngest(ctx, pgstore.IngestUpdate{
		Pubkey: pubkey, KeyID: keyID, Source: testSource, Normalized: false,
		Curve: v1.Curve_CURVE_SECP256K1, Algo: v1.Algo_ALGO_ECDSA, Sigs: realECDSASigs(t, 1),
	}); err != nil {
		t.Fatalf("first ApplyIngest: %v", err)
	}
	if got := pendingScheduleCount(t); got != 0 {
		t.Fatalf("pending rows after 1 sig = %d, want 0", got)
	}
	if _, err := s.ApplyIngest(ctx, pgstore.IngestUpdate{
		Pubkey: pubkey, KeyID: keyID, Source: testSource, Normalized: false,
		Curve: v1.Curve_CURVE_SECP256K1, Algo: v1.Algo_ALGO_ECDSA, Sigs: realECDSASigs(t, 1),
	}); err != nil {
		t.Fatalf("second ApplyIngest: %v", err)
	}
	if got := pendingScheduleCount(t); got != 1 {
		t.Fatalf("pending rows after 2 sigs = %d, want 1 (per-source axis now feasible)", got)
	}
}

func TestApplyIngestEnqueuesOnlyPooledForCrossSourceSingleSigs(t *testing.T) {
	reset(t)
	resetSigs(t)
	s := newStore(t)
	ctx := context.Background()
	pubkey := []byte("floor-cross-source")
	keyID := keyIDOf(t, s, pubkey)

	if _, err := s.ApplyIngest(ctx, pgstore.IngestUpdate{
		Pubkey: pubkey, KeyID: keyID, Source: "ethereum", Normalized: false,
		Curve: v1.Curve_CURVE_SECP256K1, Algo: v1.Algo_ALGO_ECDSA, Sigs: realECDSASigs(t, 1),
	}); err != nil {
		t.Fatalf("ethereum ApplyIngest: %v", err)
	}
	if got := pendingScheduleCount(t); got != 0 {
		t.Fatalf("pending rows after one eth sig = %d, want 0", got)
	}
	if _, err := s.ApplyIngest(ctx, pgstore.IngestUpdate{
		Pubkey: pubkey, KeyID: keyID, Source: "gnosis", Normalized: false,
		Curve: v1.Curve_CURVE_SECP256K1, Algo: v1.Algo_ALGO_ECDSA, Sigs: realECDSASigs(t, 1),
	}); err != nil {
		t.Fatalf("gnosis ApplyIngest: %v", err)
	}
	got := pendingScheduleSources(t)
	if len(got) != 1 || got[0] != pgstore.PooledSource {
		t.Fatalf("pending rows after cross-source 1+1 = %v, want exactly [%q] (only the pooled axis is feasible; the two single-sig per-source axes are not)", got, pgstore.PooledSource)
	}
}

func pendingScheduleSources(t *testing.T) []string {
	t.Helper()
	rows, err := pool.Query(context.Background(),
		`SELECT source FROM bn.pending_schedule ORDER BY source`)
	if err != nil {
		t.Fatalf("query pending_schedule sources: %v", err)
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var src string
		if err := rows.Scan(&src); err != nil {
			t.Fatalf("scan pending source: %v", err)
		}
		out = append(out, src)
	}
	if err := rows.Err(); err != nil {
		t.Fatalf("iterate pending sources: %v", err)
	}
	return out
}
