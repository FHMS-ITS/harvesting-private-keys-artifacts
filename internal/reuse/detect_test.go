package reuse_test

import (
	"bytes"
	"testing"

	"bn/internal/pgstore"
	"bn/internal/reuse"
	"bn/internal/testsig"
	v1 "bn/schemas/gen/go/biased_nonces/v1"
)

func member(keyID int64, k testsig.Keyed, known bool) pgstore.ReuseMember {
	m := pgstore.ReuseMember{
		Curve:   int16(v1.Curve_CURVE_SECP256K1),
		Algo:    int16(v1.Algo_ALGO_ECDSA),
		R:       k.Sig.R,
		S:       k.Sig.S,
		MsgHash: k.Sig.MsgHash,
		KeyID:   keyID,
		Pubkey:  k.Pubkey,
		Source:  "bitcoin",
	}
	if known {
		m.KnownPriv = k.Priv
	}
	return m
}

func recoveryFor(recs []pgstore.SharedNonceRecovery, pubkey []byte) (pgstore.SharedNonceRecovery, bool) {
	for _, r := range recs {
		if bytes.Equal(r.Pubkey, pubkey) {
			return r, true
		}
	}
	return pgstore.SharedNonceRecovery{}, false
}

func TestDetectCrossKeyRecoversUnknown(t *testing.T) {
	const shared = 7
	known := testsig.ECDSANonceKey(t, 0xA11CE, shared, 11)
	victim := testsig.ECDSANonceKey(t, 0xB0B, shared, 13)

	findings, recs, err := reuse.Detect([]pgstore.ReuseMember{
		member(1, known, true),
		member(2, victim, false),
	})
	if err != nil {
		t.Fatalf("Detect: %v", err)
	}
	if len(findings) != 1 {
		t.Fatalf("findings = %d, want 1", len(findings))
	}
	f := findings[0]
	if f.Kind != 2 || f.MemberCount != 2 || f.DistinctKeyCount != 2 {
		t.Fatalf("finding = kind %d count %d keys %d, want 2/2/2", f.Kind, f.MemberCount, f.DistinctKeyCount)
	}
	for _, ref := range f.Members {
		if !ref.Recovered {
			t.Fatalf("member %x not flagged broken", ref.Pubkey)
		}
	}
	if len(recs) != 1 {
		t.Fatalf("recoveries = %d, want 1", len(recs))
	}
	r, ok := recoveryFor(recs, victim.Pubkey)
	if !ok {
		t.Fatal("no recovery for the victim key")
	}
	if !bytes.Equal(r.Privkey, victim.Priv) {
		t.Fatalf("recovered priv %x, want %x", r.Privkey, victim.Priv)
	}
	if r.Source != "bitcoin" || r.Cause != pgstore.CauseSharedNonce {
		t.Fatalf("recovery provenance wrong: %+v", r)
	}
}

func TestDetectCrossKeyRawSchnorrOddYLever(t *testing.T) {
	const shared = 21
	lever := testsig.SchnorrRawNonceKey(t, 0xA11CE, shared, 11, true)
	victim := testsig.SchnorrRawNonceKey(t, 0xB0B, shared, 13, false)

	findings, recs, err := reuse.Detect([]pgstore.ReuseMember{
		memberSchnorrRaw(1, lever, true),
		memberSchnorrRaw(2, victim, false),
	})
	if err != nil {
		t.Fatalf("Detect: %v", err)
	}
	if len(recs) != 1 {
		t.Fatalf("recoveries = %d, want 1 (odd-Y raw lever must still break the partner)", len(recs))
	}
	r, ok := recoveryFor(recs, victim.Pubkey)
	if !ok {
		t.Fatal("no recovery for the victim key")
	}
	if !bytes.Equal(r.Privkey, victim.Priv) {
		t.Fatalf("recovered priv %x, want %x", r.Privkey, victim.Priv)
	}
	if len(findings) != 1 || findings[0].Kind != 2 || findings[0].DistinctKeyCount != 2 {
		t.Fatalf("finding = %+v, want one cross-key (kind 2, 2 distinct keys)", findings)
	}
	for _, ref := range findings[0].Members {
		if !ref.Recovered {
			t.Fatalf("member %x not flagged broken", ref.Pubkey)
		}
	}
}

func TestDetectNoKnownMemberNoRecovery(t *testing.T) {
	const shared = 9
	a := testsig.ECDSANonceKey(t, 0xAAA, shared, 11)
	b := testsig.ECDSANonceKey(t, 0xBBB, shared, 13)

	findings, recs, err := reuse.Detect([]pgstore.ReuseMember{member(1, a, false), member(2, b, false)})
	if err != nil {
		t.Fatalf("Detect: %v", err)
	}
	if len(recs) != 0 {
		t.Fatalf("recoveries = %d, want 0", len(recs))
	}
	if len(findings) != 1 || findings[0].Kind != 2 {
		t.Fatalf("want one cross-key finding, got %+v", findings)
	}
	for _, ref := range findings[0].Members {
		if ref.Recovered {
			t.Fatal("no member should be flagged broken without a lever")
		}
	}
}

func TestDetectIntraKeyClassifiedKind1(t *testing.T) {
	a1 := testsig.ECDSANonceKey(t, 0xC0FFEE, 5, 11)
	a2 := testsig.ECDSANonceKey(t, 0xC0FFEE, 5, 13)

	findings, recs, err := reuse.Detect([]pgstore.ReuseMember{member(1, a1, false), member(1, a2, false)})
	if err != nil {
		t.Fatalf("Detect: %v", err)
	}
	if len(recs) != 0 {
		t.Fatalf("recoveries = %d, want 0 (intra-key is the ingest path's job)", len(recs))
	}
	if len(findings) != 1 || findings[0].Kind != 1 || findings[0].DistinctKeyCount != 1 {
		t.Fatalf("want one intra-key finding, got %+v", findings)
	}
}

func TestDetectCrossGroupFixpoint(t *testing.T) {
	const (
		nonce1 = 5
		nonce2 = 6
	)
	a := testsig.ECDSANonceKey(t, 0xA, nonce1, 11)
	b1 := testsig.ECDSANonceKey(t, 0xB, nonce1, 13)
	b2 := testsig.ECDSANonceKey(t, 0xB, nonce2, 17)
	c := testsig.ECDSANonceKey(t, 0xC, nonce2, 19)

	findings, recs, err := reuse.Detect([]pgstore.ReuseMember{
		member(1, a, true),
		member(2, b1, false),
		member(2, b2, false),
		member(3, c, false),
	})
	if err != nil {
		t.Fatalf("Detect: %v", err)
	}
	if len(findings) != 2 {
		t.Fatalf("findings = %d, want 2 groups", len(findings))
	}
	if len(recs) != 2 {
		t.Fatalf("recoveries = %d, want 2 (B then C via the fixpoint)", len(recs))
	}
	if r, ok := recoveryFor(recs, b1.Pubkey); !ok || !bytes.Equal(r.Privkey, b1.Priv) {
		t.Fatalf("B not recovered correctly: ok=%v", ok)
	}
	if r, ok := recoveryFor(recs, c.Pubkey); !ok || !bytes.Equal(r.Privkey, c.Priv) {
		t.Fatalf("C not recovered correctly via the fixpoint: ok=%v", ok)
	}
}
