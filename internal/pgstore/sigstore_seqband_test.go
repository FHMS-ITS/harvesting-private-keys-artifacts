package pgstore_test

import (
	"context"
	"slices"
	"strings"
	"testing"

	"bn/internal/pgstore"
	v1 "bn/schemas/gen/go/biased_nonces/v1"
)

func TestFetchSeqBandAfterPerSourceReturnsBoundedBand(t *testing.T) {
	resetSigs(t)
	s := newBareStore()
	ctx := context.Background()
	keyID, err := s.GetOrCreateKeyID(ctx, []byte("pk-seqband"), v1.Curve_CURVE_SECP256K1, v1.Algo_ALGO_ECDSA)
	if err != nil {
		t.Fatalf("GetOrCreateKeyID: %v", err)
	}
	for i, seq := range []int64{10, 20, 30, 40, 50} {
		b := []byte{byte(i)}
		seedSig(t, keyID, b, b, b, "s1", seq)
	}

	got, err := s.FetchSeqBandAfter(ctx, keyID, "s1", 20, 2)
	if err != nil {
		t.Fatalf("FetchSeqBandAfter after 20: %v", err)
	}
	if want := []int64{30, 40}; !slices.Equal(got, want) {
		t.Fatalf("band after 20 limit 2 = %v, want %v", got, want)
	}

	got, err = s.FetchSeqBandAfter(ctx, keyID, "s1", 0, 3)
	if err != nil {
		t.Fatalf("FetchSeqBandAfter after 0: %v", err)
	}
	if want := []int64{10, 20, 30}; !slices.Equal(got, want) {
		t.Fatalf("band after 0 limit 3 = %v, want %v", got, want)
	}

	got, err = s.FetchSeqBandAfter(ctx, keyID, "s1", 40, 5)
	if err != nil {
		t.Fatalf("FetchSeqBandAfter after 40: %v", err)
	}
	if want := []int64{50}; !slices.Equal(got, want) {
		t.Fatalf("band after 40 limit 5 = %v, want %v", got, want)
	}

	got, err = s.FetchSeqBandAfter(ctx, keyID, "s1", 50, 5)
	if err != nil {
		t.Fatalf("FetchSeqBandAfter after 50: %v", err)
	}
	if len(got) != 0 {
		t.Fatalf("band after 50 = %v, want empty", got)
	}
}

func TestFetchSeqBandAfterPooledSpansSources(t *testing.T) {
	resetSigs(t)
	s := newBareStore()
	ctx := context.Background()
	keyID, err := s.GetOrCreateKeyID(ctx, []byte("pk-seqband-pooled"), v1.Curve_CURVE_SECP256K1, v1.Algo_ALGO_ECDSA)
	if err != nil {
		t.Fatalf("GetOrCreateKeyID: %v", err)
	}
	for i, seq := range []int64{10, 30, 50} {
		b := []byte{1, byte(i)}
		seedSig(t, keyID, b, b, b, "s1", seq)
	}
	for i, seq := range []int64{20, 40} {
		b := []byte{2, byte(i)}
		seedSig(t, keyID, b, b, b, "s2", seq)
	}

	got, err := s.FetchSeqBandAfter(ctx, keyID, "@pooled", 20, 10)
	if err != nil {
		t.Fatalf("FetchSeqBandAfter @pooled: %v", err)
	}
	if want := []int64{30, 40, 50}; !slices.Equal(got, want) {
		t.Fatalf("@pooled band after 20 = %v, want %v", got, want)
	}

	got, err = s.FetchSeqBandAfter(ctx, keyID, "s1", 20, 10)
	if err != nil {
		t.Fatalf("FetchSeqBandAfter s1: %v", err)
	}
	if want := []int64{30, 50}; !slices.Equal(got, want) {
		t.Fatalf("s1 band after 20 = %v, want %v", got, want)
	}
}

func TestFetchSeqBandAfterPlanIsIndexRangeScan(t *testing.T) {
	resetSigs(t)
	s := newBareStore()
	ctx := context.Background()
	keyID, err := s.GetOrCreateKeyID(ctx, []byte("pk-seqband-plan"), v1.Curve_CURVE_SECP256K1, v1.Algo_ALGO_ECDSA)
	if err != nil {
		t.Fatalf("GetOrCreateKeyID: %v", err)
	}
	for i := 0; i < 12; i++ {
		b := []byte{byte(i)}
		seedSig(t, keyID, b, b, b, "ethereum", int64((i+1)*10))
	}
	if _, err := pool.Exec(ctx, "ANALYZE bn.signatures"); err != nil {
		t.Fatalf("analyze: %v", err)
	}

	tx, err := pool.Begin(ctx)
	if err != nil {
		t.Fatalf("begin: %v", err)
	}
	defer tx.Rollback(ctx)
	if _, err := tx.Exec(ctx, "SET LOCAL enable_seqscan = off"); err != nil {
		t.Fatalf("disable seqscan: %v", err)
	}

	pooled := explain(t, ctx, tx, "EXPLAIN "+pgstore.SeqBandAfterPooledSQL, keyID, int64(50), 4)
	if strings.Contains(pooled, "Sort") {
		t.Fatalf("@pooled band plan contains Sort — expected an index range scan:\n%s", pooled)
	}
	if !strings.Contains(pooled, "Index") {
		t.Fatalf("@pooled band plan is not index-served (needs migration 0035):\n%s", pooled)
	}

	perSource := explain(t, ctx, tx, "EXPLAIN "+pgstore.SeqBandAfterPerSourceSQL, keyID, "ethereum", int64(50), 4)
	if strings.Contains(perSource, "Sort") {
		t.Fatalf("per-source band plan contains Sort — expected an index range scan:\n%s", perSource)
	}
	if !strings.Contains(perSource, "Index") {
		t.Fatalf("per-source band plan is not index-served:\n%s", perSource)
	}
}
