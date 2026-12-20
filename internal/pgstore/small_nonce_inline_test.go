package pgstore_test

import (
	"bytes"
	"context"
	"testing"

	"bn/internal/pgstore"
	"bn/internal/smallnonce"
	"bn/internal/testsig"
	v1 "bn/schemas/gen/go/biased_nonces/v1"
)

func TestApplyIngestInlineSmallNonceRecovery(t *testing.T) {
	resetSigsAndKeys(t)
	registerSource(t, "bitcoin", false)
	s := newBareStore()
	s.UseSmallNonceRecovery(smallnonce.RecoverFunc())
	ctx := context.Background()

	small := testsig.ECDSANonceKey(t, 0x5A11, 5, 1)

	c := int16(v1.Curve_CURVE_SECP256K1)
	seedSmallNonce(t, c, small.Sig.R, 5)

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
		t.Fatalf("ApplyIngest recoveredNow = false, want true (inline small-nonce break)")
	}

	_, _, status, priv := keyRowFor(t, small.Pubkey, "bitcoin")
	if status != 2 {
		t.Errorf("status = %d, want 2 (BROKEN)", status)
	}
	if !bytes.Equal(priv, small.Priv) {
		t.Errorf("recovered key = %x, want %x", priv, small.Priv)
	}
	if got := keyBreakClasses(t, small.Pubkey); !eqInts(got, []int{5}) {
		t.Errorf("key_break_class = %v, want [5] (small_nonce)", got)
	}
}

func TestApplyIngestSmallNonceNoFuncFailsLoud(t *testing.T) {
	resetSigsAndKeys(t)
	registerSource(t, "bitcoin", false)
	s := newBareStore()
	ctx := context.Background()

	small := testsig.ECDSANonceKey(t, 0x5A12, 5, 2)
	c := int16(v1.Curve_CURVE_SECP256K1)
	seedSmallNonce(t, c, small.Sig.R, 5)
	keyID, err := s.GetOrCreateKeyID(ctx, small.Pubkey, v1.Curve_CURVE_SECP256K1, v1.Algo_ALGO_ECDSA)
	if err != nil {
		t.Fatalf("GetOrCreateKeyID: %v", err)
	}
	if _, _, err := ingestAndDrain(t, s, ctx, pgstore.IngestUpdate{
		Pubkey: small.Pubkey, KeyID: keyID, Source: "bitcoin",
		Curve: v1.Curve_CURVE_SECP256K1, Algo: v1.Algo_ALGO_ECDSA,
		Sigs: []pgstore.SigInsert{{R: small.Sig.R, S: small.Sig.S, MsgHash: small.Sig.MsgHash, IngestSeq: 1}},
	}); err == nil {
		t.Fatalf("ApplyIngest with a seeded small-nonce hit and no recovery fn = nil error, want fail-loud")
	}
}

func TestApplyIngestSmallNonceOverridesDupNonce(t *testing.T) {
	resetSigsAndKeys(t)
	registerSource(t, "bitcoin", false)
	s := newBareStore()
	s.UseSmallNonceRecovery(smallnonce.RecoverFunc())
	ctx := context.Background()

	small := testsig.ECDSANonceKey(t, 0x5A13, 5, 3)
	c := int16(v1.Curve_CURVE_SECP256K1)
	seedSmallNonce(t, c, small.Sig.R, 5)
	keyID, err := s.GetOrCreateKeyID(ctx, small.Pubkey, v1.Curve_CURVE_SECP256K1, v1.Algo_ALGO_ECDSA)
	if err != nil {
		t.Fatalf("GetOrCreateKeyID: %v", err)
	}
	if _, recovered, err := ingestAndDrain(t, s, ctx, pgstore.IngestUpdate{
		Pubkey: small.Pubkey, KeyID: keyID, Source: "bitcoin",
		Curve: v1.Curve_CURVE_SECP256K1, Algo: v1.Algo_ALGO_ECDSA,
		Sigs:      []pgstore.SigInsert{{R: small.Sig.R, S: small.Sig.S, MsgHash: small.Sig.MsgHash, IngestSeq: 1}},
		Recovered: small.Priv, RecoveredCause: pgstore.CauseDupNonce,
	}); err != nil || !recovered {
		t.Fatalf("ApplyIngest = (recovered=%v, err=%v), want (true, nil)", recovered, err)
	}
	if got := keyBreakClasses(t, small.Pubkey); !eqInts(got, []int{5}) {
		t.Errorf("key_break_class = %v, want [5] (small-nonce overrode dup-nonce)", got)
	}
}

func TestApplyIngestKEqualDBeatsSmallNonce(t *testing.T) {
	resetSigsAndKeys(t)
	registerSource(t, "bitcoin", false)
	s := newBareStore()
	s.UseSmallNonceRecovery(smallnonce.RecoverFunc())
	ctx := context.Background()

	small := testsig.ECDSANonceKey(t, 0x5A14, 5, 3)
	c := int16(v1.Curve_CURVE_SECP256K1)
	seedSmallNonce(t, c, small.Sig.R, 5)
	keyID, err := s.GetOrCreateKeyID(ctx, small.Pubkey, v1.Curve_CURVE_SECP256K1, v1.Algo_ALGO_ECDSA)
	if err != nil {
		t.Fatalf("GetOrCreateKeyID: %v", err)
	}
	if _, recovered, err := ingestAndDrain(t, s, ctx, pgstore.IngestUpdate{
		Pubkey: small.Pubkey, KeyID: keyID, Source: "bitcoin",
		Curve: v1.Curve_CURVE_SECP256K1, Algo: v1.Algo_ALGO_ECDSA,
		Sigs:      []pgstore.SigInsert{{R: small.Sig.R, S: small.Sig.S, MsgHash: small.Sig.MsgHash, IngestSeq: 1}},
		Recovered: small.Priv, RecoveredCause: pgstore.CauseKEqualD,
		ExhibitedClasses: []pgstore.ClassFinding{{
			Class: pgstore.ClassKEqualD,
			Sigs:  []pgstore.SignatureRef{{R: small.Sig.R, MsgHash: small.Sig.MsgHash}},
		}},
	}); err != nil || !recovered {
		t.Fatalf("ApplyIngest = (recovered=%v, err=%v), want (true, nil)", recovered, err)
	}
	if got := keyBreakClasses(t, small.Pubkey); !eqInts(got, []int{3, 5}) {
		t.Errorf("key_break_class = %v, want [3 5] (k_eq_d winner + exhibited small_nonce)", got)
	}
}

func TestRecordKeyBreakReEnqueuesReuseGroups(t *testing.T) {
	resetSigsAndKeys(t)
	registerSource(t, "bitcoin", false)
	s := newBareStore()
	s.UseSmallNonceRecovery(smallnonce.RecoverFunc())
	ctx := context.Background()

	p := testsig.ECDSANonceKey(t, 0x9E7, 5, 21)
	c := int16(v1.Curve_CURVE_SECP256K1)
	seedSmallNonce(t, c, p.Sig.R, 5)
	keyID, err := s.GetOrCreateKeyID(ctx, p.Pubkey, v1.Curve_CURVE_SECP256K1, v1.Algo_ALGO_ECDSA)
	if err != nil {
		t.Fatalf("GetOrCreateKeyID: %v", err)
	}
	rGroup := make([]byte, 32)
	rGroup[0], rGroup[31] = 0x7E, 0x01
	if _, err := pool.Exec(ctx,
		`INSERT INTO bn.cross_key_member (pubkey, curve, r) VALUES ($1, $2, $3)`,
		p.Pubkey, c, rGroup); err != nil {
		t.Fatalf("seed cross_key_member: %v", err)
	}

	if _, recovered, err := ingestAndDrain(t, s, ctx, pgstore.IngestUpdate{
		Pubkey: p.Pubkey, KeyID: keyID, Source: "bitcoin",
		Curve: v1.Curve_CURVE_SECP256K1, Algo: v1.Algo_ALGO_ECDSA, Normalized: false,
		Sigs: []pgstore.SigInsert{{R: p.Sig.R, S: p.Sig.S, MsgHash: p.Sig.MsgHash, IngestSeq: 1}},
	}); err != nil || !recovered {
		t.Fatalf("ApplyIngest = (recovered=%v, err=%v), want (true, nil)", recovered, err)
	}

	rows := pendingReuseRows(t)
	if len(rows) != 1 || !bytes.Equal(rows[0], rGroup) {
		t.Fatalf("pending_reuse = %x, want exactly [%x] (P's group re-enqueued on break)", rows, rGroup)
	}
}
