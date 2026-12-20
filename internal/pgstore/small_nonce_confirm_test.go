package pgstore_test

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"log/slog"
	"path/filepath"
	"testing"

	"bn/internal/pgstore"
	"bn/internal/smallbloom"
	"bn/internal/smallnonce"
	"bn/internal/testsig"
	v1 "bn/schemas/gen/go/biased_nonces/v1"
)

const testBloomMaxBits = 16

func discardLogger() *slog.Logger { return slog.New(slog.NewTextHandler(io.Discard, nil)) }

func testFilter(t *testing.T) *smallbloom.Filter {
	t.Helper()
	f, err := smallbloom.Open(smallbloom.Params{
		Curve:   int16(v1.Curve_CURVE_SECP256K1),
		MaxBits: testBloomMaxBits, FP: 1e-6, Path: filepath.Join(t.TempDir(), "bloom.dat"),
	}, discardLogger())
	if err != nil {
		t.Fatalf("open test bloom: %v", err)
	}
	t.Cleanup(func() { f.Close() })
	return f
}

func bloomFuncs(t *testing.T, filter *smallbloom.Filter) (pgstore.SmallNonceProbeFunc, pgstore.SmallNonceConfirmFunc) {
	t.Helper()
	confirm, err := smallbloom.NewConfirmer(int16(v1.Curve_CURVE_SECP256K1), testBloomMaxBits)
	if err != nil {
		t.Fatalf("NewConfirmer: %v", err)
	}
	sk := int16(v1.Curve_CURVE_SECP256K1)
	probe := func(c int16, r []byte) bool { return c == sk && filter.MayContain(r) }
	conf := func(c int16, r []byte) (uint64, bool, error) {
		if c != sk {
			return 0, false, nil
		}
		return confirm.Resolve(r)
	}
	return probe, conf
}

func TestSmallNonceBloomInlineBreak(t *testing.T) {
	resetSigsAndKeys(t)
	registerSource(t, "bitcoin", false)
	s := newBareStore()
	s.UseSmallNonceRecovery(smallnonce.RecoverFunc())
	s.UseSmallNonceBloom(bloomFuncs(t, testFilter(t)))
	ctx := context.Background()

	small := testsig.ECDSANonceKey(t, 0x5A21, 12345, 7)
	keyID, err := s.GetOrCreateKeyID(ctx, small.Pubkey, v1.Curve_CURVE_SECP256K1, v1.Algo_ALGO_ECDSA)
	if err != nil {
		t.Fatalf("GetOrCreateKeyID: %v", err)
	}

	_, recovered, err := ingestAndDrain(t, s, ctx, pgstore.IngestUpdate{
		Pubkey: small.Pubkey, KeyID: keyID, Source: "bitcoin",
		Curve: v1.Curve_CURVE_SECP256K1, Algo: v1.Algo_ALGO_ECDSA, Normalized: false,
		Sigs: []pgstore.SigInsert{{R: small.Sig.R, S: small.Sig.S, MsgHash: small.Sig.MsgHash, IngestSeq: 1}},
	})
	if err != nil {
		t.Fatalf("ApplyIngest: %v", err)
	}
	if !recovered {
		t.Fatalf("ApplyIngest did not break the key inline; the small-nonce confirm must run inline")
	}
	_, _, status, priv := keyRowFor(t, small.Pubkey, "bitcoin")
	if status != 2 {
		t.Errorf("key status = %d after ingest, want 2 (BROKEN)", status)
	}
	if !bytes.Equal(priv, small.Priv) {
		t.Errorf("recovered key = %x, want %x", priv, small.Priv)
	}
	if got := keyBreakClasses(t, small.Pubkey); !eqInts(got, []int{5}) {
		t.Errorf("key_break_class = %v, want [5] (small_nonce)", got)
	}
}

func TestSmallNonceBloomFalsePositiveNoBreak(t *testing.T) {
	resetSigsAndKeys(t)
	registerSource(t, "bitcoin", false)
	s := newBareStore()
	s.UseSmallNonceRecovery(smallnonce.RecoverFunc())
	confirm, err := smallbloom.NewConfirmer(int16(v1.Curve_CURVE_SECP256K1), testBloomMaxBits)
	if err != nil {
		t.Fatal(err)
	}
	sk := int16(v1.Curve_CURVE_SECP256K1)
	s.UseSmallNonceBloom(
		func(c int16, r []byte) bool { return c == sk },
		func(c int16, r []byte) (uint64, bool, error) {
			if c != sk {
				return 0, false, nil
			}
			return confirm.Resolve(r)
		},
	)
	ctx := context.Background()

	big := testsig.ECDSANonceKey(t, 0x5A22, 1<<20, 9)
	keyID, err := s.GetOrCreateKeyID(ctx, big.Pubkey, v1.Curve_CURVE_SECP256K1, v1.Algo_ALGO_ECDSA)
	if err != nil {
		t.Fatalf("GetOrCreateKeyID: %v", err)
	}
	_, recovered, err := ingestAndDrain(t, s, ctx, pgstore.IngestUpdate{
		Pubkey: big.Pubkey, KeyID: keyID, Source: "bitcoin",
		Curve: v1.Curve_CURVE_SECP256K1, Algo: v1.Algo_ALGO_ECDSA,
		Sigs: []pgstore.SigInsert{{R: big.Sig.R, S: big.Sig.S, MsgHash: big.Sig.MsgHash, IngestSeq: 1}},
	})
	if err != nil {
		t.Fatalf("ApplyIngest: %v", err)
	}
	if recovered {
		t.Fatalf("a Bloom false positive broke the key; the inline confirm must resolve it to nothing")
	}
	if _, _, status, _ := keyRowFor(t, big.Pubkey, "bitcoin"); status != 1 {
		t.Errorf("key status = %d, want 1 (ACTIVE — a false positive must not break it)", status)
	}
}

func TestSmallNonceIngestGateBlocksUnfilteredCurve(t *testing.T) {
	resetSigsAndKeys(t)
	registerSource(t, "bitcoin", false)
	s := newBareStore()
	s.UseSmallNonceRecovery(smallnonce.RecoverFunc())
	sk := int16(v1.Curve_CURVE_SECP256K1)
	s.UseSmallNonceGate(func(c int16) bool { return c == sk })
	ctx := context.Background()

	sig := testsig.ECDSANonceKey(t, 0x5A24, 999, 13)
	keyID, err := s.GetOrCreateKeyID(ctx, sig.Pubkey, v1.Curve_CURVE_SECP256K1, v1.Algo_ALGO_ECDSA)
	if err != nil {
		t.Fatalf("GetOrCreateKeyID: %v", err)
	}
	if _, _, err := ingestAndDrain(t, s, ctx, pgstore.IngestUpdate{
		Pubkey: sig.Pubkey, KeyID: keyID, Source: "bitcoin",
		Curve: v1.Curve_CURVE_SECP256K1, Algo: v1.Algo_ALGO_ECDSA,
		Sigs: []pgstore.SigInsert{{R: sig.Sig.R, S: sig.Sig.S, MsgHash: sig.Sig.MsgHash, IngestSeq: 1}},
	}); err == nil {
		t.Fatalf("ingest gate did not block a Bloom-capable curve with no loaded filter")
	}
	var n int
	if err := pool.QueryRow(ctx, "SELECT count(*) FROM bn.signatures WHERE key_id=$1", keyID).Scan(&n); err != nil {
		t.Fatalf("count signatures: %v", err)
	}
	if n != 0 {
		t.Errorf("a blocked ingest persisted %d signature(s); the gate must reject before persisting", n)
	}
}

func TestSmallNonceConfirmErrorFailsLoud(t *testing.T) {
	resetSigsAndKeys(t)
	registerSource(t, "bitcoin", false)
	s := newBareStore()
	s.UseSmallNonceRecovery(smallnonce.RecoverFunc())
	sk := int16(v1.Curve_CURVE_SECP256K1)
	s.UseSmallNonceBloom(
		func(c int16, r []byte) bool { return c == sk },
		func(c int16, r []byte) (uint64, bool, error) {
			return 0, false, fmt.Errorf("simulated BSGS engine bug")
		},
	)
	ctx := context.Background()

	sig := testsig.ECDSANonceKey(t, 0x5A23, 4242, 11)
	keyID, err := s.GetOrCreateKeyID(ctx, sig.Pubkey, v1.Curve_CURVE_SECP256K1, v1.Algo_ALGO_ECDSA)
	if err != nil {
		t.Fatalf("GetOrCreateKeyID: %v", err)
	}
	if _, _, err := ingestAndDrain(t, s, ctx, pgstore.IngestUpdate{
		Pubkey: sig.Pubkey, KeyID: keyID, Source: "bitcoin",
		Curve: v1.Curve_CURVE_SECP256K1, Algo: v1.Algo_ALGO_ECDSA,
		Sigs: []pgstore.SigInsert{{R: sig.Sig.R, S: sig.Sig.S, MsgHash: sig.Sig.MsgHash, IngestSeq: 1}},
	}); err == nil {
		t.Fatalf("ApplyIngest swallowed a confirm engine-bug; expected fail-loud")
	}
}
