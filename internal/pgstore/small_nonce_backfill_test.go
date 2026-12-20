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

func TestRecordSmallNonceBreakRecoversAndRecordsClass5(t *testing.T) {
	resetSigsAndKeys(t)
	registerSource(t, "bitcoin", false)
	s := newBareStore()
	s.UseSmallNonceRecovery(smallnonce.RecoverFunc())
	ctx := context.Background()

	small := testsig.ECDSANonceKey(t, 0x5A21, 12345, 7)
	keyID, err := s.GetOrCreateKeyID(ctx, small.Pubkey, v1.Curve_CURVE_SECP256K1, v1.Algo_ALGO_ECDSA)
	if err != nil {
		t.Fatalf("GetOrCreateKeyID: %v", err)
	}
	if _, recovered, err := ingestAndDrain(t, s, ctx, pgstore.IngestUpdate{
		Pubkey: small.Pubkey, KeyID: keyID, Source: "bitcoin",
		Curve: v1.Curve_CURVE_SECP256K1, Algo: v1.Algo_ALGO_ECDSA, Normalized: false,
		Sigs: []pgstore.SigInsert{{R: small.Sig.R, S: small.Sig.S, MsgHash: small.Sig.MsgHash, IngestSeq: 1}},
	}); err != nil {
		t.Fatalf("ApplyIngest: %v", err)
	} else if recovered {
		t.Fatal("ingest broke the key with no Bloom wired; the backfill must be what breaks it")
	}
	if _, _, status, _ := keyRowFor(t, small.Pubkey, "bitcoin"); status != 1 {
		t.Fatalf("pre-backfill key status = %d, want 1 (ACTIVE)", status)
	}

	broken, err := s.RecordSmallNonceBreak(ctx, v1.Curve_CURVE_SECP256K1, v1.Algo_ALGO_ECDSA,
		small.Pubkey, "bitcoin", 12345, small.Sig.R, small.Sig.S, small.Sig.MsgHash, false)
	if err != nil {
		t.Fatalf("RecordSmallNonceBreak: %v", err)
	}
	if !broken {
		t.Fatal("RecordSmallNonceBreak reported no break for a genuine small-nonce signature")
	}
	_, _, status, priv := keyRowFor(t, small.Pubkey, "bitcoin")
	if status != 2 {
		t.Errorf("key status = %d after backfill, want 2 (BROKEN)", status)
	}
	if !bytes.Equal(priv, small.Priv) {
		t.Errorf("recovered key = %x, want %x", priv, small.Priv)
	}
	if got := keyBreakClasses(t, small.Pubkey); !eqInts(got, []int{5}) {
		t.Errorf("key_break_class = %v, want [5] (small_nonce)", got)
	}
	replay := keyBreakReplay(t, small.Pubkey, 5)
	if sigs, ok := replay["signatures"].([]any); !ok || len(sigs) == 0 {
		t.Errorf("class-5 replay blob has no reproducing signature: %v", replay["signatures"])
	}

	broken, err = s.RecordSmallNonceBreak(ctx, v1.Curve_CURVE_SECP256K1, v1.Algo_ALGO_ECDSA,
		small.Pubkey, "bitcoin", 12345, small.Sig.R, small.Sig.S, small.Sig.MsgHash, false)
	if err != nil {
		t.Fatalf("RecordSmallNonceBreak (re-run): %v", err)
	}
	if broken {
		t.Error("RecordSmallNonceBreak reported a second break for an already-broken key")
	}
	if got := keyBreakClasses(t, small.Pubkey); !eqInts(got, []int{5}) {
		t.Errorf("key_break_class after re-run = %v, want [5] (no duplicate)", got)
	}
}

func TestRecordSmallNonceBreakNonMatchingKIsNoBreak(t *testing.T) {
	resetSigsAndKeys(t)
	registerSource(t, "bitcoin", false)
	s := newBareStore()
	s.UseSmallNonceRecovery(smallnonce.RecoverFunc())
	ctx := context.Background()

	sig := testsig.ECDSANonceKey(t, 0x5A21, 12345, 7)
	keyID, err := s.GetOrCreateKeyID(ctx, sig.Pubkey, v1.Curve_CURVE_SECP256K1, v1.Algo_ALGO_ECDSA)
	if err != nil {
		t.Fatalf("GetOrCreateKeyID: %v", err)
	}
	if _, _, err := ingestAndDrain(t, s, ctx, pgstore.IngestUpdate{
		Pubkey: sig.Pubkey, KeyID: keyID, Source: "bitcoin",
		Curve: v1.Curve_CURVE_SECP256K1, Algo: v1.Algo_ALGO_ECDSA, Normalized: false,
		Sigs: []pgstore.SigInsert{{R: sig.Sig.R, S: sig.Sig.S, MsgHash: sig.Sig.MsgHash, IngestSeq: 1}},
	}); err != nil {
		t.Fatalf("ApplyIngest: %v", err)
	}

	broken, err := s.RecordSmallNonceBreak(ctx, v1.Curve_CURVE_SECP256K1, v1.Algo_ALGO_ECDSA,
		sig.Pubkey, "bitcoin", 999, sig.Sig.R, sig.Sig.S, sig.Sig.MsgHash, false)
	if err != nil {
		t.Fatalf("RecordSmallNonceBreak (non-matching k) errored, want (false, nil): %v", err)
	}
	if broken {
		t.Error("RecordSmallNonceBreak broke the key for a non-matching k")
	}
	if _, _, status, _ := keyRowFor(t, sig.Pubkey, "bitcoin"); status != 1 {
		t.Errorf("key status = %d after a non-matching k, want 1 (ACTIVE, untouched)", status)
	}
	if got := keyBreakClasses(t, sig.Pubkey); len(got) != 0 {
		t.Errorf("key_break_class = %v after a non-matching k, want none", got)
	}
}

func TestRecordSmallNonceBreakAccumulatesOnAlreadyBrokenKey(t *testing.T) {
	resetSigsAndKeys(t)
	registerSource(t, "bitcoin", false)
	s := newBareStore()
	s.UseSmallNonceRecovery(smallnonce.RecoverFunc())
	ctx := context.Background()

	const d = 0x5A30
	keyed := testsig.ECDSANonceKey(t, d, d, 7)
	small := testsig.ECDSANonceKey(t, d, 5, 1)
	keyID, err := s.GetOrCreateKeyID(ctx, keyed.Pubkey, v1.Curve_CURVE_SECP256K1, v1.Algo_ALGO_ECDSA)
	if err != nil {
		t.Fatalf("GetOrCreateKeyID: %v", err)
	}
	if _, recovered, err := ingestAndDrain(t, s, ctx, pgstore.IngestUpdate{
		Pubkey: keyed.Pubkey, KeyID: keyID, Source: "bitcoin",
		Curve: v1.Curve_CURVE_SECP256K1, Algo: v1.Algo_ALGO_ECDSA,
		Sigs:             []pgstore.SigInsert{{R: keyed.Sig.R, S: keyed.Sig.S, MsgHash: keyed.Sig.MsgHash, IngestSeq: 1}},
		Recovered:        keyed.Priv,
		RecoveredCause:   pgstore.CauseKEqualD,
		ExhibitedClasses: []pgstore.ClassFinding{{Class: pgstore.ClassKEqualD, Sigs: []pgstore.SignatureRef{{R: keyed.Sig.R, MsgHash: keyed.Sig.MsgHash}}}},
	}); err != nil || !recovered {
		t.Fatalf("pre-break ingest = (recovered=%v, err=%v), want (true, nil)", recovered, err)
	}
	if _, _, err := ingestAndDrain(t, s, ctx, pgstore.IngestUpdate{
		Pubkey: keyed.Pubkey, KeyID: keyID, Source: "bitcoin",
		Curve: v1.Curve_CURVE_SECP256K1, Algo: v1.Algo_ALGO_ECDSA,
		Sigs: []pgstore.SigInsert{{R: small.Sig.R, S: small.Sig.S, MsgHash: small.Sig.MsgHash, IngestSeq: 2}},
	}); err != nil {
		t.Fatalf("store small-nonce sig: %v", err)
	}

	broken, err := s.RecordSmallNonceBreak(ctx, v1.Curve_CURVE_SECP256K1, v1.Algo_ALGO_ECDSA,
		keyed.Pubkey, "bitcoin", 5, small.Sig.R, small.Sig.S, small.Sig.MsgHash, false)
	if err != nil {
		t.Fatalf("RecordSmallNonceBreak: %v", err)
	}
	if broken {
		t.Error("RecordSmallNonceBreak reported a break for an already-broken key")
	}
	if got := keyBreakClasses(t, keyed.Pubkey); !eqInts(got, []int{3, 5}) {
		t.Errorf("key_break_class = %v, want [3 5] (small_nonce accumulated onto k_eq_d)", got)
	}
}

func TestDistinctCorpusCurves(t *testing.T) {
	resetSigsAndKeys(t)
	s := newBareStore()
	ctx := context.Background()

	for i, k := range []struct {
		d     int64
		curve v1.Curve
	}{
		{0x11, v1.Curve_CURVE_SECP256K1},
		{0x22, v1.Curve_CURVE_SECP256K1},
		{0x33, v1.Curve_CURVE_SECP256R1},
	} {
		keyed := testsig.ECDSANonceKey(t, k.d, int64(100+i), 9)
		if _, err := s.GetOrCreateKeyID(ctx, keyed.Pubkey, k.curve, v1.Algo_ALGO_ECDSA); err != nil {
			t.Fatalf("GetOrCreateKeyID[%d]: %v", i, err)
		}
	}

	got, err := s.DistinctCorpusCurves(ctx)
	if err != nil {
		t.Fatalf("DistinctCorpusCurves: %v", err)
	}
	gotInts := make([]int, len(got))
	for i, c := range got {
		gotInts[i] = int(c)
	}
	if !eqInts(gotInts, []int{int(v1.Curve_CURVE_SECP256K1), int(v1.Curve_CURVE_SECP256R1)}) {
		t.Errorf("DistinctCorpusCurves = %v, want [1 2] (distinct, ascending)", gotInts)
	}
}

func TestLookupPubkeyByKeyID(t *testing.T) {
	resetSigsAndKeys(t)
	s := newBareStore()
	ctx := context.Background()

	keyed := testsig.ECDSANonceKey(t, 0x44, 6, 9)
	keyID, err := s.GetOrCreateKeyID(ctx, keyed.Pubkey, v1.Curve_CURVE_SECP256K1, v1.Algo_ALGO_ECDSA)
	if err != nil {
		t.Fatalf("GetOrCreateKeyID: %v", err)
	}

	curve, algo, pubkey, err := s.LookupPubkeyByKeyID(ctx, keyID)
	if err != nil {
		t.Fatalf("LookupPubkeyByKeyID: %v", err)
	}
	if curve != v1.Curve_CURVE_SECP256K1 || algo != v1.Algo_ALGO_ECDSA {
		t.Errorf("curve/algo = %v/%v, want SECP256K1/ECDSA", curve, algo)
	}
	if !bytes.Equal(pubkey, keyed.Pubkey) {
		t.Errorf("pubkey = %x, want %x", pubkey, keyed.Pubkey)
	}

	if _, _, _, err := s.LookupPubkeyByKeyID(ctx, keyID+999999); err == nil {
		t.Error("LookupPubkeyByKeyID for a missing key_id returned no error")
	}
}

func TestRefetchSmallNonceSig(t *testing.T) {
	resetSigsAndKeys(t)
	registerSource(t, "bitcoin", false)
	s := newBareStore()
	ctx := context.Background()

	keyed := testsig.ECDSANonceKey(t, 0x55, 7, 11)
	keyID, err := s.GetOrCreateKeyID(ctx, keyed.Pubkey, v1.Curve_CURVE_SECP256K1, v1.Algo_ALGO_ECDSA)
	if err != nil {
		t.Fatalf("GetOrCreateKeyID: %v", err)
	}
	if _, _, err := ingestAndDrain(t, s, ctx, pgstore.IngestUpdate{
		Pubkey: keyed.Pubkey, KeyID: keyID, Source: "bitcoin",
		Curve: v1.Curve_CURVE_SECP256K1, Algo: v1.Algo_ALGO_ECDSA,
		Sigs: []pgstore.SigInsert{{R: keyed.Sig.R, S: keyed.Sig.S, MsgHash: keyed.Sig.MsgHash, IngestSeq: 1}},
	}); err != nil {
		t.Fatalf("store sig: %v", err)
	}

	sSig, msgHash, source, err := s.RefetchSmallNonceSig(ctx, keyID, keyed.Sig.R)
	if err != nil {
		t.Fatalf("RefetchSmallNonceSig: %v", err)
	}
	if !bytes.Equal(sSig, keyed.Sig.S) || !bytes.Equal(msgHash, keyed.Sig.MsgHash) || source != "bitcoin" {
		t.Errorf("refetch = (s=%x, h=%x, src=%s), want (%x, %x, bitcoin)", sSig, msgHash, source, keyed.Sig.S, keyed.Sig.MsgHash)
	}

	if _, _, _, err := s.RefetchSmallNonceSig(ctx, keyID, []byte("nonexistent-r")); err == nil {
		t.Error("RefetchSmallNonceSig for a missing (key_id, r) returned no error")
	}
}

func TestSignaturePartitionsCoverAllRows(t *testing.T) {
	resetSigsAndKeys(t)
	registerSource(t, "bitcoin", false)
	s := newBareStore()
	ctx := context.Background()

	want := map[string]bool{}
	for i, d := range []int64{0x66, 0x77, 0x88} {
		keyed := testsig.ECDSANonceKey(t, d, int64(30+i), 9)
		keyID, err := s.GetOrCreateKeyID(ctx, keyed.Pubkey, v1.Curve_CURVE_SECP256K1, v1.Algo_ALGO_ECDSA)
		if err != nil {
			t.Fatalf("GetOrCreateKeyID[%d]: %v", i, err)
		}
		if _, _, err := ingestAndDrain(t, s, ctx, pgstore.IngestUpdate{
			Pubkey: keyed.Pubkey, KeyID: keyID, Source: "bitcoin",
			Curve: v1.Curve_CURVE_SECP256K1, Algo: v1.Algo_ALGO_ECDSA,
			Sigs: []pgstore.SigInsert{{R: keyed.Sig.R, S: keyed.Sig.S, MsgHash: keyed.Sig.MsgHash, IngestSeq: int64(i + 1)}},
		}); err != nil {
			t.Fatalf("store sig[%d]: %v", i, err)
		}
		want[fmt.Sprintf("%d:%x", keyID, keyed.Sig.R)] = true
	}

	parts, err := s.SignaturePartitions(ctx)
	if err != nil {
		t.Fatalf("SignaturePartitions: %v", err)
	}
	if len(parts) != 64 {
		t.Errorf("SignaturePartitions returned %d partitions, want 64", len(parts))
	}

	got := map[string]bool{}
	for _, p := range parts {
		if err := s.StreamPartition(ctx, p, func(keyID int64, r []byte) error {
			got[fmt.Sprintf("%d:%x", keyID, r)] = true
			return nil
		}); err != nil {
			t.Fatalf("StreamPartition %s: %v", p, err)
		}
	}
	for k := range want {
		if !got[k] {
			t.Errorf("row %s was not streamed by any partition", k)
		}
	}

	if err := s.StreamPartition(ctx, "not_a_partition", func(int64, []byte) error { return nil }); err == nil {
		t.Error("StreamPartition for an unknown partition returned no error")
	}
}
