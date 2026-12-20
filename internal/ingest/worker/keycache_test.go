package worker

import (
	"context"
	"io"
	"log/slog"
	"testing"

	"bn/internal/pgstore"
	v1 "bn/schemas/gen/go/biased_nonces/v1"
)

func TestKeyCacheHitMissAndEviction(t *testing.T) {
	c := newKeyCache(4, 1)
	if _, ok := c.get([]byte("a")); ok {
		t.Fatal("empty cache must miss")
	}
	c.put([]byte("a"), keyEntry{keyID: 1, curve: v1.Curve_CURVE_SECP256K1, algo: v1.Algo_ALGO_ECDSA})
	if e, ok := c.get([]byte("a")); !ok || e.keyID != 1 {
		t.Fatalf("hit: got %+v ok=%v, want keyID=1", e, ok)
	}
	c.put([]byte("b"), keyEntry{keyID: 2})
	c.put([]byte("c"), keyEntry{keyID: 3})
	c.put([]byte("d"), keyEntry{keyID: 4})
	c.get([]byte("a"))
	c.put([]byte("e"), keyEntry{keyID: 5})
	if _, ok := c.get([]byte("b")); ok {
		t.Error("b should have been evicted as least-recently-used")
	}
	for _, k := range []string{"a", "c", "d", "e"} {
		if _, ok := c.get([]byte(k)); !ok {
			t.Errorf("%s should still be cached", k)
		}
	}
}

type countingKeyStore struct {
	keyID int64
	calls int
}

func (s *countingKeyStore) GetOrCreateKeyIDInserted(context.Context, []byte, v1.Curve, v1.Algo) (int64, bool, error) {
	s.calls++
	return s.keyID, true, nil
}

func (s *countingKeyStore) ApplyIngestFast(context.Context, pgstore.IngestUpdate, bool) (bool, pgstore.RecoveryCause, bool, error) {
	return false, 0, false, nil
}

func newCacheTestWorker(pg sigStore) *Worker {
	return New(pg, nil, slog.New(slog.NewTextHandler(io.Discard, nil)), nil)
}

func TestResolveKeyIDServesRepeatFromCache(t *testing.T) {
	fake := &countingKeyStore{keyID: 42}
	w := newCacheTestWorker(fake)
	pub := []byte("pubkey-repeat")
	for i := 0; i < 5; i++ {
		id, _, err := w.resolveKeyID(context.Background(), pub, v1.Curve_CURVE_SECP256K1, v1.Algo_ALGO_ECDSA)
		if err != nil || id != 42 {
			t.Fatalf("resolve #%d: id=%d err=%v", i, id, err)
		}
	}
	if fake.calls != 1 {
		t.Errorf("GetOrCreateKeyIDInserted called %d times, want 1 (repeat pubkey served from cache)", fake.calls)
	}
}

func TestResolveKeyIDMismatchFailsLoudFromCache(t *testing.T) {
	fake := &countingKeyStore{keyID: 7}
	w := newCacheTestWorker(fake)
	pub := []byte("pubkey-mismatch")
	if _, _, err := w.resolveKeyID(context.Background(), pub, v1.Curve_CURVE_SECP256K1, v1.Algo_ALGO_ECDSA); err != nil {
		t.Fatalf("first resolve: %v", err)
	}
	before := fake.calls
	if _, _, err := w.resolveKeyID(context.Background(), pub, v1.Curve_CURVE_SECP256R1, v1.Algo_ALGO_ECDSA); err == nil {
		t.Fatal("curve mismatch on a cache hit must fail loud, got nil error")
	}
	if fake.calls != before {
		t.Errorf("mismatch check hit the store (calls %d→%d); it must be served from cache", before, fake.calls)
	}
}
