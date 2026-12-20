package pgstore_test

import (
	"context"
	"errors"
	"testing"

	"github.com/jackc/pgx/v5"

	"bn/internal/pgstore"
	v1 "bn/schemas/gen/go/biased_nonces/v1"
)

func sourceStats(t *testing.T, source string) (signatures, keys int64, exists bool) {
	t.Helper()
	err := pool.QueryRow(context.Background(),
		"SELECT signatures, keys FROM bn.source_stats WHERE source=$1", source).
		Scan(&signatures, &keys)
	if errors.Is(err, pgx.ErrNoRows) {
		return 0, 0, false
	}
	if err != nil {
		t.Fatalf("read source_stats %q: %v", source, err)
	}
	return signatures, keys, true
}

func flushSourceStats(t *testing.T, s *pgstore.Store) {
	t.Helper()
	if err := s.FlushSourceStats(context.Background()); err != nil {
		t.Fatalf("flush source_stats: %v", err)
	}
}

func ingestUpdate(pubkey []byte, source string) pgstore.IngestUpdate {
	return pgstore.IngestUpdate{
		Pubkey: pubkey,
		Source: source,
		Curve:  v1.Curve_CURVE_SECP256K1,
		Algo:   v1.Algo_ALGO_ECDSA,
	}
}

func TestApplyIngestMaintainsSourceStats(t *testing.T) {
	reset(t)
	s := newStore(t)

	pk1 := []byte("src-stats-key-1")

	if _, _, err := applyDelta(t, s, ingestUpdate(pk1, testSource), 4); err != nil {
		t.Fatalf("ingest pk1 #1: %v", err)
	}
	flushSourceStats(t, s)
	if sig, keys, ok := sourceStats(t, testSource); !ok || sig != 4 || keys != 1 {
		t.Fatalf("after new key: sigs=%d keys=%d exists=%v, want 4/1/true", sig, keys, ok)
	}

	if _, _, err := applyDelta(t, s, ingestUpdate(pk1, testSource), 3); err != nil {
		t.Fatalf("ingest pk1 #2: %v", err)
	}
	flushSourceStats(t, s)
	if sig, keys, _ := sourceStats(t, testSource); sig != 7 || keys != 1 {
		t.Fatalf("after more sigs: sigs=%d keys=%d, want 7/1", sig, keys)
	}

	pk2 := []byte("src-stats-key-2")
	if _, _, err := applyDelta(t, s, ingestUpdate(pk2, testSource), 2); err != nil {
		t.Fatalf("ingest pk2: %v", err)
	}
	flushSourceStats(t, s)
	if sig, keys, _ := sourceStats(t, testSource); sig != 9 || keys != 2 {
		t.Fatalf("after second key: sigs=%d keys=%d, want 9/2", sig, keys)
	}

	if _, _, err := applyDelta(t, s, ingestUpdate(pk1, testSource), 0); err != nil {
		t.Fatalf("redeliver pk1: %v", err)
	}
	flushSourceStats(t, s)
	if sig, keys, _ := sourceStats(t, testSource); sig != 9 || keys != 2 {
		t.Fatalf("after redelivery: sigs=%d keys=%d, want 9/2 (unchanged)", sig, keys)
	}
}

func TestApplyIngestSourceStatsExcludesPooled(t *testing.T) {
	reset(t)
	s := newStore(t)
	pk := []byte("src-stats-multi")

	if _, _, err := applyDelta(t, s, ingestUpdate(pk, testSource), 5); err != nil {
		t.Fatalf("ingest source A: %v", err)
	}
	if _, _, err := applyDelta(t, s, ingestUpdate(pk, "ethereum"), 3); err != nil {
		t.Fatalf("ingest source B: %v", err)
	}
	flushSourceStats(t, s)

	if sig, keys, _ := sourceStats(t, testSource); sig != 5 || keys != 1 {
		t.Fatalf("source A stats = %d/%d, want 5/1", sig, keys)
	}
	if sig, keys, _ := sourceStats(t, "ethereum"); sig != 3 || keys != 1 {
		t.Fatalf("source B stats = %d/%d, want 3/1", sig, keys)
	}
	var n int
	if err := pool.QueryRow(context.Background(),
		"SELECT count(*) FROM bn.source_stats WHERE source LIKE '@%'").Scan(&n); err != nil {
		t.Fatalf("count @-prefixed rows: %v", err)
	}
	if n != 0 {
		t.Fatalf("source_stats has %d @-prefixed rows, want 0", n)
	}
}

func TestReconcileSourceStats(t *testing.T) {
	reset(t)
	s := newStore(t)
	ctx := context.Background()

	if _, _, err := applyDelta(t, s, ingestUpdate([]byte("recon-a1"), testSource), 4); err != nil {
		t.Fatalf("ingest a1: %v", err)
	}
	if _, _, err := applyDelta(t, s, ingestUpdate([]byte("recon-a2"), testSource), 6); err != nil {
		t.Fatalf("ingest a2: %v", err)
	}
	if _, _, err := applyDelta(t, s, ingestUpdate([]byte("recon-b1"), "ethereum"), 2); err != nil {
		t.Fatalf("ingest b1: %v", err)
	}
	flushSourceStats(t, s)

	if _, err := pool.Exec(ctx, `UPDATE bn.source_stats SET signatures=999, keys=999`); err != nil {
		t.Fatalf("perturb: %v", err)
	}
	if _, err := pool.Exec(ctx,
		`INSERT INTO bn.source_stats (source, signatures, keys) VALUES ('gnosis', 42, 7)`); err != nil {
		t.Fatalf("insert stale: %v", err)
	}

	got, err := s.ReconcileSourceStats(ctx)
	if err != nil {
		t.Fatalf("reconcile: %v", err)
	}

	if sig, keys, _ := sourceStats(t, testSource); sig != 10 || keys != 2 {
		t.Fatalf("%s after reconcile = %d/%d, want 10/2", testSource, sig, keys)
	}
	if sig, keys, _ := sourceStats(t, "ethereum"); sig != 2 || keys != 1 {
		t.Fatalf("ethereum after reconcile = %d/%d, want 2/1", sig, keys)
	}
	if _, _, ok := sourceStats(t, "gnosis"); ok {
		t.Fatalf("stale gnosis row survived reconcile")
	}
	if len(got) != 2 {
		t.Fatalf("reconcile returned %d rows, want 2 (testSource, ethereum)", len(got))
	}
}

func TestApplyIngestSourceStatsCountsNewKeyRowWithoutNewSigs(t *testing.T) {
	reset(t)
	s := newStore(t)
	ctx := context.Background()
	pk := []byte("src-stats-crosspost")
	keyID := keyIDOf(t, s, pk)
	sigs := realECDSASigs(t, 3)

	if _, _, err := ingestAndDrain(t, s, ctx, pgstore.IngestUpdate{
		Pubkey: pk, KeyID: keyID, Source: testSource,
		Curve: v1.Curve_CURVE_SECP256K1, Algo: v1.Algo_ALGO_ECDSA, Sigs: sigs,
	}); err != nil {
		t.Fatalf("ingest source A: %v", err)
	}
	if _, _, err := ingestAndDrain(t, s, ctx, pgstore.IngestUpdate{
		Pubkey: pk, KeyID: keyID, Source: "ethereum",
		Curve: v1.Curve_CURVE_SECP256K1, Algo: v1.Algo_ALGO_ECDSA, Sigs: sigs,
	}); err != nil {
		t.Fatalf("ingest source B (cross-post): %v", err)
	}
	flushSourceStats(t, s)

	if sig, keys, ok := sourceStats(t, "ethereum"); !ok || sig != 0 || keys != 1 {
		t.Fatalf("cross-post source = sigs=%d keys=%d exists=%v, want 0/1/true", sig, keys, ok)
	}
	if _, err := s.ReconcileSourceStats(ctx); err != nil {
		t.Fatalf("reconcile: %v", err)
	}
	if sig, keys, _ := sourceStats(t, "ethereum"); sig != 0 || keys != 1 {
		t.Fatalf("after reconcile cross-post source = %d/%d, want 0/1", sig, keys)
	}
}

func TestReconcileSourceStatsExcludesPooled(t *testing.T) {
	reset(t)
	s := newStore(t)
	ctx := context.Background()
	pk := []byte("recon-pooled")

	if _, _, err := applyDelta(t, s, ingestUpdate(pk, testSource), 4); err != nil {
		t.Fatalf("ingest A: %v", err)
	}
	if _, _, err := applyDelta(t, s, ingestUpdate(pk, "ethereum"), 3); err != nil {
		t.Fatalf("ingest B: %v", err)
	}
	var pooled int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM bn.keys WHERE source='@pooled'`).Scan(&pooled); err != nil {
		t.Fatalf("count pooled keys: %v", err)
	}
	if pooled == 0 {
		t.Fatal("expected a @pooled bn.keys row after two-source ingest")
	}

	got, err := s.ReconcileSourceStats(ctx)
	if err != nil {
		t.Fatalf("reconcile: %v", err)
	}
	var n int
	if err := pool.QueryRow(ctx,
		`SELECT count(*) FROM bn.source_stats WHERE source LIKE '@%'`).Scan(&n); err != nil {
		t.Fatalf("count @-prefixed rows: %v", err)
	}
	if n != 0 {
		t.Fatalf("reconcile inserted %d @-prefixed rows, want 0", n)
	}
	for _, st := range got {
		if st.Source == "@pooled" {
			t.Fatalf("reconcile returned an @pooled row")
		}
	}
}

func TestApplyIngestSourceStatsDeferredUntilFlush(t *testing.T) {
	reset(t)
	s := newStore(t)
	pk := []byte("src-stats-deferred")

	if _, _, err := applyDelta(t, s, ingestUpdate(pk, testSource), 5); err != nil {
		t.Fatalf("ingest: %v", err)
	}
	if _, _, ok := sourceStats(t, testSource); ok {
		t.Fatal("source_stats row exists before flush; the rollup write must be deferred off the ingest tx")
	}
	flushSourceStats(t, s)
	if sig, keys, ok := sourceStats(t, testSource); !ok || sig != 5 || keys != 1 {
		t.Fatalf("after flush: sigs=%d keys=%d exists=%v, want 5/1/true", sig, keys, ok)
	}
}

func TestFlushSourceStatsAccumulatesMultipleBundles(t *testing.T) {
	reset(t)
	s := newStore(t)
	pk1 := []byte("accum-1")
	pk2 := []byte("accum-2")

	if _, _, err := applyDelta(t, s, ingestUpdate(pk1, testSource), 4); err != nil {
		t.Fatalf("bundle 1: %v", err)
	}
	if _, _, err := applyDelta(t, s, ingestUpdate(pk1, testSource), 3); err != nil {
		t.Fatalf("bundle 2: %v", err)
	}
	if _, _, err := applyDelta(t, s, ingestUpdate(pk2, testSource), 2); err != nil {
		t.Fatalf("bundle 3: %v", err)
	}
	flushSourceStats(t, s)
	if sig, keys, ok := sourceStats(t, testSource); !ok || sig != 9 || keys != 2 {
		t.Fatalf("after batched flush: sigs=%d keys=%d exists=%v, want 9/2/true", sig, keys, ok)
	}
	flushSourceStats(t, s)
	if sig, keys, _ := sourceStats(t, testSource); sig != 9 || keys != 2 {
		t.Fatalf("empty flush changed counts: sigs=%d keys=%d, want 9/2", sig, keys)
	}
}

func TestFlushSourceStatsRetainsDeltasOnError(t *testing.T) {
	reset(t)
	s := newStore(t)
	pk := []byte("flush-retry")

	if _, _, err := applyDelta(t, s, ingestUpdate(pk, testSource), 6); err != nil {
		t.Fatalf("ingest: %v", err)
	}
	cancelled, cancel := context.WithCancel(context.Background())
	cancel()
	if err := s.FlushSourceStats(cancelled); err == nil {
		t.Fatal("expected flush error on cancelled context")
	}
	if _, _, ok := sourceStats(t, testSource); ok {
		t.Fatal("failed flush committed a row; the tx must have rolled back")
	}
	flushSourceStats(t, s)
	if sig, keys, ok := sourceStats(t, testSource); !ok || sig != 6 || keys != 1 {
		t.Fatalf("after retry flush: sigs=%d keys=%d exists=%v, want 6/1/true", sig, keys, ok)
	}
}
