package pgstore_test

import (
	"context"
	"sync"
	"sync/atomic"
	"testing"

	"bn/internal/pgstore"
	v1 "bn/schemas/gen/go/biased_nonces/v1"
)

func oneshotStore() *pgstore.Store {
	s := newBareStore()
	s.UseOneShotIngest(true)
	return s
}

func fastSingleSig(t *testing.T, s *pgstore.Store, source string, pubkey []byte, meta map[string]string) (int64, bool, bool) {
	t.Helper()
	ctx := context.Background()
	keyID, inserted, err := s.GetOrCreateKeyIDInserted(ctx, pubkey, v1.Curve_CURVE_SECP256K1, v1.Algo_ALGO_ECDSA)
	if err != nil {
		t.Fatalf("resolve key_id: %v", err)
	}
	sig := realECDSASigs(t, 1)[0]
	sig.Metadata = meta
	recoveredNow, _, fastPath, err := s.ApplyIngestFast(ctx, pgstore.IngestUpdate{
		Pubkey: pubkey, KeyID: keyID, Source: source,
		Curve: v1.Curve_CURVE_SECP256K1, Algo: v1.Algo_ALGO_ECDSA,
		Sigs: []pgstore.SigInsert{sig},
	}, inserted)
	if err != nil {
		t.Fatalf("ApplyIngestFast: %v", err)
	}
	return keyID, recoveredNow, fastPath
}

func slowSingleSig(t *testing.T, s *pgstore.Store, source string, pubkey []byte, meta map[string]string) int64 {
	t.Helper()
	ctx := context.Background()
	keyID := keyIDOf(t, s, pubkey)
	sig := realECDSASigs(t, 1)[0]
	sig.Metadata = meta
	if _, err := s.ApplyIngest(ctx, pgstore.IngestUpdate{
		Pubkey: pubkey, KeyID: keyID, Source: source,
		Curve: v1.Curve_CURVE_SECP256K1, Algo: v1.Algo_ALGO_ECDSA,
		Sigs: []pgstore.SigInsert{sig},
	}); err != nil {
		t.Fatalf("ApplyIngest: %v", err)
	}
	return keyID
}

func sigMetadata(t *testing.T, keyID int64) *string {
	t.Helper()
	var meta *string
	if err := pool.QueryRow(context.Background(),
		"SELECT metadata::text FROM bn.signatures WHERE key_id=$1", keyID).Scan(&meta); err != nil {
		t.Fatalf("read signature metadata (key_id=%d): %v", keyID, err)
	}
	return meta
}

func TestApplyIngestFastSingleSig(t *testing.T) {
	reset(t)
	s := oneshotStore()

	keyID, recoveredNow, fastPath := fastSingleSig(t, s, testSource, []byte("oneshot-happy"), nil)
	if recoveredNow {
		t.Fatal("fast path reported a recovery on an all-new bundle")
	}
	if !fastPath {
		t.Fatal("qualifying all-new single-sig bundle did NOT take the one-shot CTE path")
	}

	count, watermark, status, recovered := keyRowFor(t, []byte("oneshot-happy"), testSource)
	if count != 1 || status != 1 || recovered != nil || watermark != 0 {
		t.Fatalf("key row = count %d status %d watermark %d recovered %v, want 1/1/0/nil",
			count, status, watermark, recovered)
	}
	var sigCount int
	if err := pool.QueryRow(context.Background(),
		"SELECT count(*) FROM bn.signatures WHERE key_id=$1", keyID).Scan(&sigCount); err != nil {
		t.Fatalf("count signatures: %v", err)
	}
	if sigCount != 1 {
		t.Fatalf("stored %d signatures, want 1", sigCount)
	}
	if n := pendingScheduleCount(t); n != 0 {
		t.Fatalf("pending_schedule has %d rows, want 0 (single-sig is below the HNP floor)", n)
	}
	flushSourceStats(t, s)
	if sig, keys, ok := sourceStats(t, testSource); !ok || sig != 1 || keys != 1 {
		t.Fatalf("source_stats = sigs %d keys %d exists %v, want 1/1/true", sig, keys, ok)
	}
}

func TestApplyIngestFastMetadataEquivalence(t *testing.T) {
	reset(t)
	fast := oneshotStore()
	slow := newBareStore()

	fixtures := []struct {
		name string
		meta map[string]string
	}{
		{"bitcoin", map[string]string{"blk": "0000000000000000000abc", "txid": "9f8e7d", "sp": "0", "ht": "830000", "t": "1700000000"}},
		{"cardano-tx-witness", map[string]string{"kind": "tx-witness", "slot": "104829301", "tx": "a1b2c3d4"}},
		{"cardano-op-cert", map[string]string{"kind": "op-cert", "slot": "104829999", "tx": "deadbeef"}},
		{"dnssec", map[string]string{"zone": "example.com", "rrset": "DNSKEY", "flags": "257", "algorithm": "13"}},
		{"single-key", map[string]string{"provenance": "solana:mainnet:slot=250000000"}},
		{"empty", map[string]string{}},
		{"nil", nil},
	}
	for i, f := range fixtures {
		t.Run(f.name, func(t *testing.T) {
			fastKey, _, fastPath := fastSingleSig(t, fast, testSource, []byte("oneshot-meta-fast-"+f.name), f.meta)
			if !fastPath {
				t.Fatalf("metadata fixture %q did not take the one-shot CTE path", f.name)
			}
			slowKey := slowSingleSig(t, slow, "ethereum", []byte("oneshot-meta-slow-"+f.name), f.meta)

			got := sigMetadata(t, fastKey)
			want := sigMetadata(t, slowKey)
			switch {
			case got == nil && want == nil:
			case got == nil || want == nil:
				t.Fatalf("metadata NULL-ness differs: fast=%v slow=%v", got, want)
			case *got != *want:
				t.Fatalf("stored metadata jsonb differs:\n fast=%s\n slow=%s", *got, *want)
			}
			if (f.name == "empty" || f.name == "nil") && got != nil {
				t.Fatalf("empty/nil metadata stored %q, want SQL NULL", *got)
			}
			if i == 0 && got == nil {
				t.Fatal("bitcoin metadata stored as NULL — provenance dropped (HIGH regression)")
			}
		})
	}
}

func TestApplyIngestFastSemanticEquivalence(t *testing.T) {
	reset(t)
	fast := oneshotStore()
	slow := newBareStore()

	fastSingleSig(t, fast, testSource, []byte("oneshot-sem-fast"), map[string]string{"k": "v"})
	slowSingleSig(t, slow, "ethereum", []byte("oneshot-sem-slow"), map[string]string{"k": "v"})

	fc, fw, fs, fr := keyRowFor(t, []byte("oneshot-sem-fast"), testSource)
	sc, sw, ss, sr := keyRowFor(t, []byte("oneshot-sem-slow"), "ethereum")
	if fc != sc || fw != sw || fs != ss || (fr == nil) != (sr == nil) {
		t.Fatalf("key state differs: fast=(%d,%d,%d,%v) slow=(%d,%d,%d,%v)", fc, fw, fs, fr, sc, sw, ss, sr)
	}
	if fc != 1 || fs != 1 || fr != nil {
		t.Fatalf("fast key state = count %d status %d recovered %v, want 1/1/nil", fc, fs, fr)
	}
	flushSourceStats(t, fast)
	flushSourceStats(t, slow)
	fsig, fkeys, _ := sourceStats(t, testSource)
	ssig, skeys, _ := sourceStats(t, "ethereum")
	if fsig != ssig || fkeys != skeys || fsig != 1 || fkeys != 1 {
		t.Fatalf("source_stats differ: fast=(%d,%d) slow=(%d,%d), want (1,1) both", fsig, fkeys, ssig, skeys)
	}
}

func TestApplyIngestFastFallsBackMultiSig(t *testing.T) {
	reset(t)
	s := oneshotStore()
	ctx := context.Background()
	pubkey := []byte("oneshot-multisig")

	keyID, inserted, err := s.GetOrCreateKeyIDInserted(ctx, pubkey, v1.Curve_CURVE_SECP256K1, v1.Algo_ALGO_ECDSA)
	if err != nil {
		t.Fatalf("resolve key_id: %v", err)
	}
	_, _, fastPath, err := s.ApplyIngestFast(ctx, pgstore.IngestUpdate{
		Pubkey: pubkey, KeyID: keyID, Source: testSource,
		Curve: v1.Curve_CURVE_SECP256K1, Algo: v1.Algo_ALGO_ECDSA,
		Sigs: realECDSASigs(t, 2),
	}, inserted)
	if err != nil {
		t.Fatalf("ApplyIngestFast (multi-sig): %v", err)
	}
	if fastPath {
		t.Fatal("multi-sig bundle took the one-shot CTE path; it must fall back to the transaction")
	}
	if count, _, status, _ := keyRowFor(t, pubkey, testSource); count != 2 || status != 1 {
		t.Fatalf("key row = count %d status %d, want 2/1", count, status)
	}
	if n := pendingScheduleCount(t); n != 1 {
		t.Fatalf("pending_schedule has %d rows, want 1 (multi-sig fell back and crossed the HNP floor)", n)
	}
}

func TestApplyIngestFastDisabledMatchesSlow(t *testing.T) {
	reset(t)
	off := newBareStore()
	ctx := context.Background()
	pubkey := []byte("oneshot-disabled")

	keyID, inserted, err := off.GetOrCreateKeyIDInserted(ctx, pubkey, v1.Curve_CURVE_SECP256K1, v1.Algo_ALGO_ECDSA)
	if err != nil {
		t.Fatalf("resolve key_id: %v", err)
	}
	sig := realECDSASigs(t, 1)[0]
	sig.Metadata = map[string]string{"blk": "1", "txid": "aa"}
	_, _, fastPath, err := off.ApplyIngestFast(ctx, pgstore.IngestUpdate{
		Pubkey: pubkey, KeyID: keyID, Source: testSource,
		Curve: v1.Curve_CURVE_SECP256K1, Algo: v1.Algo_ALGO_ECDSA,
		Sigs: []pgstore.SigInsert{sig},
	}, inserted)
	if err != nil {
		t.Fatalf("ApplyIngestFast (disabled): %v", err)
	}
	if fastPath {
		t.Fatal("one-shot path taken while BN_INGEST_ONESHOT is off; the flag must gate it")
	}
	if count, _, status, recovered := keyRowFor(t, pubkey, testSource); count != 1 || status != 1 || recovered != nil {
		t.Fatalf("key row = count %d status %d recovered %v, want 1/1/nil", count, status, recovered)
	}
	if m := sigMetadata(t, keyID); m == nil {
		t.Fatal("metadata dropped on the disabled (slow) path")
	}
}

func TestApplyIngestFastConcurrentSamePubkey(t *testing.T) {
	reset(t)
	s := oneshotStore()
	ctx := context.Background()
	pubkey := []byte("oneshot-concurrent")

	const n = 6
	sigs := realECDSASigs(t, n)
	var errCount int64
	var wg sync.WaitGroup
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(sig pgstore.SigInsert) {
			defer wg.Done()
			keyID, inserted, err := s.GetOrCreateKeyIDInserted(ctx, pubkey, v1.Curve_CURVE_SECP256K1, v1.Algo_ALGO_ECDSA)
			if err != nil {
				atomic.AddInt64(&errCount, 1)
				return
			}
			if _, _, _, err := s.ApplyIngestFast(ctx, pgstore.IngestUpdate{
				Pubkey: pubkey, KeyID: keyID, Source: testSource,
				Curve: v1.Curve_CURVE_SECP256K1, Algo: v1.Algo_ALGO_ECDSA,
				Sigs: []pgstore.SigInsert{sig},
			}, inserted); err != nil {
				atomic.AddInt64(&errCount, 1)
			}
		}(sigs[i])
	}
	wg.Wait()
	if errCount != 0 {
		t.Fatalf("%d concurrent ingest errors", errCount)
	}
	if count, _, status, _ := keyRowFor(t, pubkey, testSource); count != n || status != 1 {
		t.Fatalf("key row = count %d status %d, want %d/1 (no bundle lost)", count, status, n)
	}
	flushSourceStats(t, s)
	if sig, keys, _ := sourceStats(t, testSource); sig != int64(n) || (keys != 1 && keys != 2) {
		t.Fatalf("source_stats = sigs %d keys %d, want sigs %d and keys ∈ {1,2} (the key row counted once, +1 allowed for the documented pre-check race)", sig, keys, n)
	}
}

func TestApplyIngestFastMultiSourcePooled(t *testing.T) {
	reset(t)
	s := oneshotStore()
	pubkey := []byte("oneshot-multisource")

	fastSingleSig(t, s, testSource, pubkey, map[string]string{"src": "a"})
	slowKeyID := func() int64 {
		ctx := context.Background()
		keyID, inserted, err := s.GetOrCreateKeyIDInserted(ctx, pubkey, v1.Curve_CURVE_SECP256K1, v1.Algo_ALGO_ECDSA)
		if err != nil {
			t.Fatalf("resolve key_id (source B): %v", err)
		}
		if inserted {
			t.Fatal("second source resolved inserted=true for an existing pubkey")
		}
		sig := realECDSASigs(t, 1)[0]
		sig.Metadata = map[string]string{"src": "b"}
		_, _, fastPath, err := s.ApplyIngestFast(ctx, pgstore.IngestUpdate{
			Pubkey: pubkey, KeyID: keyID, Source: "ethereum",
			Curve: v1.Curve_CURVE_SECP256K1, Algo: v1.Algo_ALGO_ECDSA,
			Sigs: []pgstore.SigInsert{sig},
		}, inserted)
		if err != nil {
			t.Fatalf("ApplyIngestFast (source B): %v", err)
		}
		if fastPath {
			t.Fatal("second source (existing pubkey) took the one-shot CTE path; it must fall back for pooled activation")
		}
		return keyID
	}()
	_ = slowKeyID

	if count, _, _, _ := keyRowFor(t, pubkey, "@pooled"); count != 2 {
		t.Fatalf("@pooled count = %d, want 2 (both sources' signatures pooled)", count)
	}
	if count, _, _, _ := keyRowFor(t, pubkey, testSource); count != 1 {
		t.Fatalf("source A count = %d, want 1", count)
	}
	if count, _, _, _ := keyRowFor(t, pubkey, "ethereum"); count != 1 {
		t.Fatalf("source B count = %d, want 1", count)
	}
}
