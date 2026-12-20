package pgstore_test

import (
	"bytes"
	"context"
	"fmt"
	"testing"

	"bn/internal/pgstore"
	"bn/internal/smallnonce"
	"bn/internal/testsig"
	v1 "bn/schemas/gen/go/biased_nonces/v1"
)

func smallKeyBloom(entries map[string]uint64) (pgstore.SmallNonceProbeFunc, pgstore.SmallNonceConfirmFunc) {
	probe := func(_ int16, r []byte) bool { _, ok := entries[string(r)]; return ok }
	confirm := func(_ int16, r []byte) (uint64, bool, error) {
		k, ok := entries[string(r)]
		return k, ok, nil
	}
	return probe, confirm
}

func probeKeyFor(t *testing.T, curve v1.Curve, algo v1.Algo, pubkey []byte) string {
	t.Helper()
	pk, err := smallnonce.PubkeyProbeKey(int(curve), algo, pubkey)
	if err != nil {
		t.Fatalf("PubkeyProbeKey: %v", err)
	}
	return string(pk)
}

func TestApplyIngestSmallPrivatekeyRecovery(t *testing.T) {
	resetSigsAndKeys(t)
	registerSource(t, "bitcoin", false)
	s := oneshotStore()
	probe, confirm := smallKeyBloom(nil)
	s.UseSmallNonceBloom(probe, confirm)
	s.UseSmallNonceRecovery(smallnonce.RecoverFunc())
	s.UseSmallPrivatekey(smallnonce.PubkeyProbeKeyFunc(), smallnonce.SmallPrivatekeyRecoverFunc())
	ctx := context.Background()

	small := testsig.ECDSANonceKey(t, 7, int64(0x1_0000_0007), 11)
	entries := map[string]uint64{
		probeKeyFor(t, v1.Curve_CURVE_SECP256K1, v1.Algo_ALGO_ECDSA, small.Pubkey): 7,
	}
	probe2, confirm2 := smallKeyBloom(entries)
	s.UseSmallNonceBloom(probe2, confirm2)

	keyID, inserted, err := s.GetOrCreateKeyIDInserted(ctx, small.Pubkey, v1.Curve_CURVE_SECP256K1, v1.Algo_ALGO_ECDSA)
	if err != nil {
		t.Fatalf("GetOrCreateKeyIDInserted: %v", err)
	}
	recoveredNow, cause, fastPath, err := s.ApplyIngestFast(ctx, pgstore.IngestUpdate{
		Pubkey: small.Pubkey, KeyID: keyID, Source: "bitcoin",
		Curve: v1.Curve_CURVE_SECP256K1, Algo: v1.Algo_ALGO_ECDSA,
		Sigs: []pgstore.SigInsert{{R: small.Sig.R, S: small.Sig.S, MsgHash: small.Sig.MsgHash, IngestSeq: 1}},
	}, inserted)
	if err != nil {
		t.Fatalf("ApplyIngestFast: %v", err)
	}
	if !recoveredNow {
		t.Fatalf("recoveredNow = false, want true (small_privatekey break)")
	}
	if fastPath {
		t.Errorf("fastPath = true, want false (a small_privatekey finding MUST force the slow path)")
	}
	if cause != pgstore.CauseSmallPrivatekey {
		t.Errorf("recoveredCause = %d, want %d (CauseSmallPrivatekey)", cause, pgstore.CauseSmallPrivatekey)
	}
	_, _, status, priv := keyRowFor(t, small.Pubkey, "bitcoin")
	if status != 2 {
		t.Errorf("status = %d, want 2 (BROKEN)", status)
	}
	if !bytes.Equal(priv, small.Priv) {
		t.Errorf("recovered key = %x, want %x", priv, small.Priv)
	}
	if got := keyBreakClasses(t, small.Pubkey); !eqInts(got, []int{9}) {
		t.Errorf("key_break_class = %v, want [9] (small_privatekey)", got)
	}
}

func TestApplyIngestSmallPrivatekeyRedeliveryIdempotent(t *testing.T) {
	resetSigsAndKeys(t)
	registerSource(t, "bitcoin", false)
	s := oneshotStore()
	s.UseSmallNonceRecovery(smallnonce.RecoverFunc())
	s.UseSmallPrivatekey(smallnonce.PubkeyProbeKeyFunc(), smallnonce.SmallPrivatekeyRecoverFunc())
	ctx := context.Background()

	small := testsig.ECDSANonceKey(t, 7, int64(0x1_0000_0007), 11)
	probe, confirm := smallKeyBloom(map[string]uint64{
		probeKeyFor(t, v1.Curve_CURVE_SECP256K1, v1.Algo_ALGO_ECDSA, small.Pubkey): 7,
	})
	s.UseSmallNonceBloom(probe, confirm)

	ingest := func(seq int64) (bool, pgstore.RecoveryCause) {
		keyID, inserted, err := s.GetOrCreateKeyIDInserted(ctx, small.Pubkey, v1.Curve_CURVE_SECP256K1, v1.Algo_ALGO_ECDSA)
		if err != nil {
			t.Fatalf("GetOrCreateKeyIDInserted: %v", err)
		}
		recoveredNow, cause, _, err := s.ApplyIngestFast(ctx, pgstore.IngestUpdate{
			Pubkey: small.Pubkey, KeyID: keyID, Source: "bitcoin",
			Curve: v1.Curve_CURVE_SECP256K1, Algo: v1.Algo_ALGO_ECDSA,
			Sigs: []pgstore.SigInsert{{R: small.Sig.R, S: small.Sig.S, MsgHash: small.Sig.MsgHash, IngestSeq: seq}},
		}, inserted)
		if err != nil {
			t.Fatalf("ApplyIngestFast: %v", err)
		}
		return recoveredNow, cause
	}

	if rec, cause := ingest(1); !rec || cause != pgstore.CauseSmallPrivatekey {
		t.Fatalf("first ingest = (recoveredNow=%v, cause=%d), want (true, CauseSmallPrivatekey)", rec, cause)
	}
	if rec, _ := ingest(2); rec {
		t.Errorf("second ingest recoveredNow = true, want false (first-write-wins; no double break)")
	}
	_, _, status, _ := keyRowFor(t, small.Pubkey, "bitcoin")
	if status != 2 {
		t.Errorf("status = %d, want 2 (BROKEN)", status)
	}
	if got := keyBreakClasses(t, small.Pubkey); !eqInts(got, []int{9}) {
		t.Errorf("key_break_class = %v, want [9] (exactly one class-9 row after redelivery)", got)
	}
}

func TestApplyIngestSmallPrivatekeyOverridesDupNonce(t *testing.T) {
	resetSigsAndKeys(t)
	registerSource(t, "bitcoin", false)
	s := newBareStore()
	s.UseSmallNonceRecovery(smallnonce.RecoverFunc())
	s.UseSmallPrivatekey(smallnonce.PubkeyProbeKeyFunc(), smallnonce.SmallPrivatekeyRecoverFunc())
	ctx := context.Background()

	small := testsig.ECDSANonceKey(t, 9, int64(0x1_0000_0009), 13)
	probe, confirm := smallKeyBloom(map[string]uint64{
		probeKeyFor(t, v1.Curve_CURVE_SECP256K1, v1.Algo_ALGO_ECDSA, small.Pubkey): 9,
	})
	s.UseSmallNonceBloom(probe, confirm)

	keyID, inserted, err := s.GetOrCreateKeyIDInserted(ctx, small.Pubkey, v1.Curve_CURVE_SECP256K1, v1.Algo_ALGO_ECDSA)
	if err != nil {
		t.Fatalf("GetOrCreateKeyIDInserted: %v", err)
	}
	_, cause, _, err := s.ApplyIngestFast(ctx, pgstore.IngestUpdate{
		Pubkey: small.Pubkey, KeyID: keyID, Source: "bitcoin",
		Curve: v1.Curve_CURVE_SECP256K1, Algo: v1.Algo_ALGO_ECDSA,
		Sigs:           []pgstore.SigInsert{{R: small.Sig.R, S: small.Sig.S, MsgHash: small.Sig.MsgHash, IngestSeq: 1}},
		Recovered:      small.Priv,
		RecoveredCause: pgstore.CauseDupNonce,
		ExhibitedClasses: []pgstore.ClassFinding{{
			Class: pgstore.ClassIntraKeyReuse,
			Sigs:  []pgstore.SignatureRef{{R: small.Sig.R, MsgHash: small.Sig.MsgHash}},
		}},
	}, inserted)
	if err != nil {
		t.Fatalf("ApplyIngestFast: %v", err)
	}
	if cause != pgstore.CauseSmallPrivatekey {
		t.Errorf("recoveredCause = %d, want %d (small_privatekey beats dup_nonce)", cause, pgstore.CauseSmallPrivatekey)
	}
	if got := keyBreakClasses(t, small.Pubkey); !eqInts(got, []int{2, 9}) {
		t.Errorf("key_break_class = %v, want [2 9] (intra_key_reuse + small_privatekey)", got)
	}
}

func TestApplyIngestSmallPrivatekeyOverridesSmallNonce(t *testing.T) {
	resetSigsAndKeys(t)
	registerSource(t, "bitcoin", false)
	s := newBareStore()
	s.UseSmallNonceRecovery(smallnonce.RecoverFunc())
	s.UseSmallPrivatekey(smallnonce.PubkeyProbeKeyFunc(), smallnonce.SmallPrivatekeyRecoverFunc())
	ctx := context.Background()

	small := testsig.ECDSANonceKey(t, 6, 5, 17)
	entries := map[string]uint64{
		string(small.Sig.R): 5,
		probeKeyFor(t, v1.Curve_CURVE_SECP256K1, v1.Algo_ALGO_ECDSA, small.Pubkey): 6,
	}
	probe, confirm := smallKeyBloom(entries)
	s.UseSmallNonceBloom(probe, confirm)

	keyID, inserted, err := s.GetOrCreateKeyIDInserted(ctx, small.Pubkey, v1.Curve_CURVE_SECP256K1, v1.Algo_ALGO_ECDSA)
	if err != nil {
		t.Fatalf("GetOrCreateKeyIDInserted: %v", err)
	}
	_, cause, _, err := s.ApplyIngestFast(ctx, pgstore.IngestUpdate{
		Pubkey: small.Pubkey, KeyID: keyID, Source: "bitcoin",
		Curve: v1.Curve_CURVE_SECP256K1, Algo: v1.Algo_ALGO_ECDSA,
		Sigs: []pgstore.SigInsert{{R: small.Sig.R, S: small.Sig.S, MsgHash: small.Sig.MsgHash, IngestSeq: 1}},
	}, inserted)
	if err != nil {
		t.Fatalf("ApplyIngestFast: %v", err)
	}
	if cause != pgstore.CauseSmallPrivatekey {
		t.Errorf("recoveredCause = %d, want %d (small_privatekey NOT demoted to small_nonce — H1)", cause, pgstore.CauseSmallPrivatekey)
	}
	if got := keyBreakClasses(t, small.Pubkey); !eqInts(got, []int{5, 9}) {
		t.Errorf("key_break_class = %v, want [5 9] (small_nonce + small_privatekey)", got)
	}
}

func TestApplyIngestSmallPrivatekeyBeatsKEqualD(t *testing.T) {
	resetSigsAndKeys(t)
	registerSource(t, "bitcoin", false)
	s := newBareStore()
	s.UseSmallNonceRecovery(smallnonce.RecoverFunc())
	s.UseSmallPrivatekey(smallnonce.PubkeyProbeKeyFunc(), smallnonce.SmallPrivatekeyRecoverFunc())
	ctx := context.Background()

	small := testsig.ECDSANonceKey(t, 8, 8, 19)
	probe, confirm := smallKeyBloom(map[string]uint64{
		probeKeyFor(t, v1.Curve_CURVE_SECP256K1, v1.Algo_ALGO_ECDSA, small.Pubkey): 8,
	})
	s.UseSmallNonceBloom(probe, confirm)

	keyID, inserted, err := s.GetOrCreateKeyIDInserted(ctx, small.Pubkey, v1.Curve_CURVE_SECP256K1, v1.Algo_ALGO_ECDSA)
	if err != nil {
		t.Fatalf("GetOrCreateKeyIDInserted: %v", err)
	}
	_, cause, _, err := s.ApplyIngestFast(ctx, pgstore.IngestUpdate{
		Pubkey: small.Pubkey, KeyID: keyID, Source: "bitcoin",
		Curve: v1.Curve_CURVE_SECP256K1, Algo: v1.Algo_ALGO_ECDSA,
		Sigs:           []pgstore.SigInsert{{R: small.Sig.R, S: small.Sig.S, MsgHash: small.Sig.MsgHash, IngestSeq: 1}},
		Recovered:      small.Priv,
		RecoveredCause: pgstore.CauseKEqualD,
		ExhibitedClasses: []pgstore.ClassFinding{{
			Class: pgstore.ClassKEqualD,
			Sigs:  []pgstore.SignatureRef{{R: small.Sig.R, MsgHash: small.Sig.MsgHash}},
		}},
	}, inserted)
	if err != nil {
		t.Fatalf("ApplyIngestFast: %v", err)
	}
	if cause != pgstore.CauseSmallPrivatekey {
		t.Errorf("recoveredCause = %d, want %d (small_privatekey beats k==d — L1)", cause, pgstore.CauseSmallPrivatekey)
	}
	if got := keyBreakClasses(t, small.Pubkey); !eqInts(got, []int{3, 5, 9}) {
		t.Errorf("key_break_class = %v, want [3 5 9] (k_eq_d + small_nonce + small_privatekey)", got)
	}
}

func TestApplyIngestSmallPrivatekeyBloomFalsePositive(t *testing.T) {
	resetSigsAndKeys(t)
	registerSource(t, "bitcoin", false)
	s := newBareStore()
	s.UseSmallNonceRecovery(smallnonce.RecoverFunc())
	s.UseSmallPrivatekey(smallnonce.PubkeyProbeKeyFunc(), smallnonce.SmallPrivatekeyRecoverFunc())
	ctx := context.Background()

	k := testsig.ECDSANonceKey(t, 0xDEADBEEF01, int64(0x1_0000_0003), 23)
	probe := func(_ int16, _ []byte) bool { return true }
	confirm := func(_ int16, _ []byte) (uint64, bool, error) { return 0, false, nil }
	s.UseSmallNonceBloom(probe, confirm)

	keyID, inserted, err := s.GetOrCreateKeyIDInserted(ctx, k.Pubkey, v1.Curve_CURVE_SECP256K1, v1.Algo_ALGO_ECDSA)
	if err != nil {
		t.Fatalf("GetOrCreateKeyIDInserted: %v", err)
	}
	recoveredNow, _, _, err := s.ApplyIngestFast(ctx, pgstore.IngestUpdate{
		Pubkey: k.Pubkey, KeyID: keyID, Source: "bitcoin",
		Curve: v1.Curve_CURVE_SECP256K1, Algo: v1.Algo_ALGO_ECDSA,
		Sigs: []pgstore.SigInsert{{R: k.Sig.R, S: k.Sig.S, MsgHash: k.Sig.MsgHash, IngestSeq: 1}},
	}, inserted)
	if err != nil {
		t.Fatalf("ApplyIngestFast (Bloom FP): %v", err)
	}
	if recoveredNow {
		t.Errorf("recoveredNow = true on a Bloom false positive, want false (silent drop)")
	}
	_, _, status, _ := keyRowFor(t, k.Pubkey, "bitcoin")
	if status != 1 {
		t.Errorf("status = %d, want 1 (ACTIVE — FP must not break the key)", status)
	}
	if got := keyBreakClasses(t, k.Pubkey); len(got) != 0 {
		t.Errorf("key_break_class = %v, want [] (FP records no class)", got)
	}
}

func TestApplyIngestSmallPrivatekeyConfirmErrorFailsLoud(t *testing.T) {
	resetSigsAndKeys(t)
	registerSource(t, "bitcoin", false)
	s := newBareStore()
	s.UseSmallNonceRecovery(smallnonce.RecoverFunc())
	s.UseSmallPrivatekey(smallnonce.PubkeyProbeKeyFunc(), smallnonce.SmallPrivatekeyRecoverFunc())
	ctx := context.Background()

	k := testsig.ECDSANonceKey(t, 0xC0FFEE02, int64(0x1_0000_0005), 29)
	probe := func(_ int16, _ []byte) bool { return true }
	confirm := func(_ int16, _ []byte) (uint64, bool, error) { return 0, false, fmt.Errorf("bsgs engine bug") }
	s.UseSmallNonceBloom(probe, confirm)

	keyID, inserted, err := s.GetOrCreateKeyIDInserted(ctx, k.Pubkey, v1.Curve_CURVE_SECP256K1, v1.Algo_ALGO_ECDSA)
	if err != nil {
		t.Fatalf("GetOrCreateKeyIDInserted: %v", err)
	}
	if _, _, _, err := s.ApplyIngestFast(ctx, pgstore.IngestUpdate{
		Pubkey: k.Pubkey, KeyID: keyID, Source: "bitcoin",
		Curve: v1.Curve_CURVE_SECP256K1, Algo: v1.Algo_ALGO_ECDSA,
		Sigs: []pgstore.SigInsert{{R: k.Sig.R, S: k.Sig.S, MsgHash: k.Sig.MsgHash, IngestSeq: 1}},
	}, inserted); err == nil {
		t.Fatalf("ApplyIngestFast with a confirm engine error = nil, want fail-loud")
	}
}

func TestApplyIngestSmallPrivatekeyWrongScalarFailsLoud(t *testing.T) {
	resetSigsAndKeys(t)
	registerSource(t, "bitcoin", false)
	s := newBareStore()
	s.UseSmallNonceRecovery(smallnonce.RecoverFunc())
	s.UseSmallPrivatekey(smallnonce.PubkeyProbeKeyFunc(), smallnonce.SmallPrivatekeyRecoverFunc())
	ctx := context.Background()

	small := testsig.ECDSANonceKey(t, 7, int64(0x1_0000_0007), 31)
	probe, confirm := smallKeyBloom(map[string]uint64{
		probeKeyFor(t, v1.Curve_CURVE_SECP256K1, v1.Algo_ALGO_ECDSA, small.Pubkey): 999,
	})
	s.UseSmallNonceBloom(probe, confirm)

	keyID, inserted, err := s.GetOrCreateKeyIDInserted(ctx, small.Pubkey, v1.Curve_CURVE_SECP256K1, v1.Algo_ALGO_ECDSA)
	if err != nil {
		t.Fatalf("GetOrCreateKeyIDInserted: %v", err)
	}
	if _, _, _, err := s.ApplyIngestFast(ctx, pgstore.IngestUpdate{
		Pubkey: small.Pubkey, KeyID: keyID, Source: "bitcoin",
		Curve: v1.Curve_CURVE_SECP256K1, Algo: v1.Algo_ALGO_ECDSA,
		Sigs: []pgstore.SigInsert{{R: small.Sig.R, S: small.Sig.S, MsgHash: small.Sig.MsgHash, IngestSeq: 1}},
	}, inserted); err == nil {
		t.Fatalf("ApplyIngestFast with a non-recovering confirmed scalar = nil, want fail-loud (engine inconsistency)")
	}
}
