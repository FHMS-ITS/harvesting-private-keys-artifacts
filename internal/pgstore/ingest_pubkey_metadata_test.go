package pgstore_test

import (
	"context"
	"encoding/json"
	"fmt"
	"reflect"
	"sync"
	"sync/atomic"
	"testing"

	"bn/internal/pgstore"
	v1 "bn/schemas/gen/go/biased_nonces/v1"
)

func keyMetadata(t *testing.T, pubkey []byte, source string) (typ string, m map[string]string) {
	t.Helper()
	var text string
	if err := pool.QueryRow(context.Background(),
		"SELECT jsonb_typeof(metadata), metadata::text FROM bn.keys WHERE pubkey=$1 AND source=$2",
		pubkey, source).Scan(&typ, &text); err != nil {
		t.Fatalf("read key metadata (%q/%s): %v", pubkey, source, err)
	}
	if typ == "object" {
		m = map[string]string{}
		if err := json.Unmarshal([]byte(text), &m); err != nil {
			t.Fatalf("decode key metadata %q: %v", text, err)
		}
	}
	return typ, m
}

func ingestPK(t *testing.T, s *pgstore.Store, source string, pubkey []byte, pkMeta map[string]string) {
	t.Helper()
	ctx := context.Background()
	keyID, inserted, err := s.GetOrCreateKeyIDInserted(ctx, pubkey, v1.Curve_CURVE_SECP256K1, v1.Algo_ALGO_ECDSA)
	if err != nil {
		t.Fatalf("resolve key_id: %v", err)
	}
	if _, _, _, err := s.ApplyIngestFast(ctx, pgstore.IngestUpdate{
		Pubkey: pubkey, KeyID: keyID, Source: source,
		Curve: v1.Curve_CURVE_SECP256K1, Algo: v1.Algo_ALGO_ECDSA,
		Sigs:           []pgstore.SigInsert{realECDSASigs(t, 1)[0]},
		PubkeyMetadata: pkMeta,
	}, inserted); err != nil {
		t.Fatalf("ApplyIngestFast (%s): %v", source, err)
	}
}

func TestApplyIngestPubkeyMetadataStored(t *testing.T) {
	reset(t)
	s := oneshotStore()
	pk := []byte("pkmeta-stored")
	meta := map[string]string{"zone": "example.com", "flags": "257", "algorithm": "13"}

	ingestPK(t, s, testSource, pk, meta)

	typ, got := keyMetadata(t, pk, testSource)
	if typ != "object" {
		t.Fatalf("bn.keys.metadata jsonb_typeof=%q, want object", typ)
	}
	if !reflect.DeepEqual(got, meta) {
		t.Fatalf("bn.keys.metadata = %v, want %v (pubkey_metadata dropped at ingest?)", got, meta)
	}
}

func TestApplyIngestPubkeyMetadataMergeOnRepeat(t *testing.T) {
	reset(t)
	s := oneshotStore()
	pk := []byte("pkmeta-merge")

	ingestPK(t, s, testSource, pk, map[string]string{"zone": "a.com", "flags": "256"})
	ingestPK(t, s, testSource, pk, map[string]string{"flags": "257", "algorithm": "13"})

	typ, got := keyMetadata(t, pk, testSource)
	want := map[string]string{"zone": "a.com", "flags": "257", "algorithm": "13"}
	if typ != "object" || !reflect.DeepEqual(got, want) {
		t.Fatalf("merged metadata = %v (typ %s), want %v", got, typ, want)
	}
}

func TestApplyIngestPubkeyMetadataEmptyPreservesExisting(t *testing.T) {
	reset(t)
	s := oneshotStore()
	pk := []byte("pkmeta-empty")
	first := map[string]string{"zone": "z.com", "flags": "257"}

	ingestPK(t, s, testSource, pk, first)
	ingestPK(t, s, testSource, pk, nil)

	typ, got := keyMetadata(t, pk, testSource)
	if typ != "object" {
		t.Fatalf("metadata jsonb_typeof=%q after an empty-metadata bundle, want object "+
			"(a nil→\"null\" merge would coerce it into an array)", typ)
	}
	if !reflect.DeepEqual(got, first) {
		t.Fatalf("metadata = %v after an empty bundle, want unchanged %v", got, first)
	}
}

func TestApplyIngestPubkeyMetadataFastSlowEquivalence(t *testing.T) {
	reset(t)
	fast := oneshotStore()
	slow := newBareStore()
	meta := map[string]string{"zone": "eq.com", "flags": "257", "algorithm": "14"}

	ingestPK(t, fast, testSource, []byte("pkmeta-eq-fast"), meta)

	ctx := context.Background()
	slowPk := []byte("pkmeta-eq-slow")
	if _, err := slow.ApplyIngest(ctx, pgstore.IngestUpdate{
		Pubkey: slowPk, KeyID: keyIDOf(t, slow, slowPk), Source: "ethereum",
		Curve: v1.Curve_CURVE_SECP256K1, Algo: v1.Algo_ALGO_ECDSA,
		Sigs:           []pgstore.SigInsert{realECDSASigs(t, 1)[0]},
		PubkeyMetadata: meta,
	}); err != nil {
		t.Fatalf("ApplyIngest (slow): %v", err)
	}

	_, fm := keyMetadata(t, []byte("pkmeta-eq-fast"), testSource)
	_, sm := keyMetadata(t, slowPk, "ethereum")
	if !reflect.DeepEqual(fm, sm) || !reflect.DeepEqual(fm, meta) {
		t.Fatalf("fast=%v slow=%v, want both %v", fm, sm, meta)
	}
}

func TestApplyIngestPubkeyMetadataSiblingMerge(t *testing.T) {
	reset(t)
	s := oneshotStore()
	pk := []byte("pkmeta-sibling")

	ingestPK(t, s, testSource, pk, map[string]string{"zone": "sib.com", "flags": "256"})
	ingestPK(t, s, "ethereum", pk, map[string]string{"flags": "257", "algorithm": "14"})

	typ, gotB := keyMetadata(t, pk, "ethereum")
	wantB := map[string]string{"zone": "sib.com", "flags": "257", "algorithm": "14"}
	if typ != "object" || !reflect.DeepEqual(gotB, wantB) {
		t.Fatalf("source B metadata = %v (typ %s), want %v (sibling inherit + bundle merge)", gotB, typ, wantB)
	}
	_, gotA := keyMetadata(t, pk, testSource)
	wantA := map[string]string{"zone": "sib.com", "flags": "256"}
	if !reflect.DeepEqual(gotA, wantA) {
		t.Fatalf("source A metadata = %v, want unchanged %v", gotA, wantA)
	}
}

func TestApplyIngestPubkeyMetadataFastConflictMerge(t *testing.T) {
	reset(t)
	s := oneshotStore()
	ctx := context.Background()
	pk := []byte("pkmeta-fast-conflict")

	if _, err := pool.Exec(ctx,
		"INSERT INTO bn.keys (pubkey, source, curve, algo, metadata) VALUES ($1,$2,$3,$4,$5::jsonb)",
		pk, testSource, int16(v1.Curve_CURVE_SECP256K1), int16(v1.Algo_ALGO_ECDSA),
		`{"zone":"pre.com","flags":"256"}`); err != nil {
		t.Fatalf("pre-seed bn.keys row: %v", err)
	}

	keyID, inserted, err := s.GetOrCreateKeyIDInserted(ctx, pk, v1.Curve_CURVE_SECP256K1, v1.Algo_ALGO_ECDSA)
	if err != nil {
		t.Fatalf("resolve key_id: %v", err)
	}
	if !inserted {
		t.Fatal("expected inserted=true (no bn.pubkeys row was pre-seeded)")
	}
	_, _, fastPath, err := s.ApplyIngestFast(ctx, pgstore.IngestUpdate{
		Pubkey: pk, KeyID: keyID, Source: testSource,
		Curve: v1.Curve_CURVE_SECP256K1, Algo: v1.Algo_ALGO_ECDSA,
		Sigs:           []pgstore.SigInsert{realECDSASigs(t, 1)[0]},
		PubkeyMetadata: map[string]string{"flags": "257", "algorithm": "13"},
	}, inserted)
	if err != nil {
		t.Fatalf("ApplyIngestFast: %v", err)
	}
	if !fastPath {
		t.Fatal("expected the one-shot CTE path (inserted=true, single new sig)")
	}

	typ, got := keyMetadata(t, pk, testSource)
	want := map[string]string{"zone": "pre.com", "flags": "257", "algorithm": "13"}
	if typ != "object" || !reflect.DeepEqual(got, want) {
		t.Fatalf("fast DO UPDATE metadata = %v (typ %s), want %v", got, typ, want)
	}
}

func TestApplyIngestPubkeyMetadataConcurrentMerge(t *testing.T) {
	reset(t)
	s := oneshotStore()
	pk := []byte("pkmeta-concurrent")
	const n = 6
	sigs := realECDSASigs(t, n)

	var wg sync.WaitGroup
	var errc int64
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(i int, sig pgstore.SigInsert) {
			defer wg.Done()
			ctx := context.Background()
			keyID, inserted, err := s.GetOrCreateKeyIDInserted(ctx, pk, v1.Curve_CURVE_SECP256K1, v1.Algo_ALGO_ECDSA)
			if err != nil {
				atomic.AddInt64(&errc, 1)
				return
			}
			if _, _, _, err := s.ApplyIngestFast(ctx, pgstore.IngestUpdate{
				Pubkey: pk, KeyID: keyID, Source: testSource,
				Curve: v1.Curve_CURVE_SECP256K1, Algo: v1.Algo_ALGO_ECDSA,
				Sigs:           []pgstore.SigInsert{sig},
				PubkeyMetadata: map[string]string{fmt.Sprintf("g%d", i): "1"},
			}, inserted); err != nil {
				atomic.AddInt64(&errc, 1)
			}
		}(i, sigs[i])
	}
	wg.Wait()
	if errc != 0 {
		t.Fatalf("%d concurrent ingest errors", errc)
	}

	typ, got := keyMetadata(t, pk, testSource)
	if typ != "object" {
		t.Fatalf("metadata jsonb_typeof=%q, want object", typ)
	}
	for i := 0; i < n; i++ {
		if got[fmt.Sprintf("g%d", i)] != "1" {
			t.Fatalf("metadata %v missing key g%d — a concurrent bundle's pubkey_metadata was dropped", got, i)
		}
	}
}
