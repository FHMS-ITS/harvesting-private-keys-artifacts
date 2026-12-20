// Patch test added by the biased-nonces project. NOT part of upstream
// zmap/dns. Exercises the reentrant verify seam (VerifyCollect) and proves it
// is behaviourally equivalent to the global-SigSink Verify path, including the
// nil-sink EdDSA contract that the guard-dispatch in Verify preserves.

package dns

import (
	"crypto"
	"encoding/base64"
	"errors"
	"reflect"
	"testing"
)

// sigFixture builds a DNSKEY + a freshly-signed RRSIG over a single A record
// for the given algorithm, returning the key, the RRSIG, and the rrset.
func sigFixture(t *testing.T, algo uint8, bits int) (*DNSKEY, *RRSIG, []RR) {
	t.Helper()
	key := &DNSKEY{
		Hdr:       RR_Header{Name: "example.", Rrtype: TypeDNSKEY, Class: ClassINET, Ttl: 3600},
		Flags:     256, // ZSK, ZONE bit set
		Protocol:  3,
		Algorithm: algo,
	}
	priv, err := key.Generate(bits)
	if err != nil {
		t.Fatalf("Generate(algo=%d): %v", algo, err)
	}
	rr, err := NewRR("example. 3600 IN A 192.0.2.1")
	if err != nil {
		t.Fatal(err)
	}
	rrset := []RR{rr}
	sig := &RRSIG{
		Hdr:         RR_Header{Name: "example.", Rrtype: TypeRRSIG, Class: ClassINET, Ttl: 3600},
		TypeCovered: TypeA,
		Algorithm:   algo,
		Labels:      uint8(CountLabel("example.")),
		OrigTtl:     3600,
		Expiration:  1800000000,
		Inception:   1700000000,
		KeyTag:      key.KeyTag(),
		SignerName:  key.Hdr.Name,
	}
	signer, ok := priv.(crypto.Signer)
	if !ok {
		t.Fatalf("generated key for algo=%d is not a crypto.Signer", algo)
	}
	if err := sig.Sign(signer, rrset); err != nil {
		t.Fatalf("Sign(algo=%d): %v", algo, err)
	}
	return key, sig, rrset
}

// TestVerifyCollect_ECDSAEquivalence proves the reentrant path returns exactly
// the SigResult the global SigSink path emits, and that Verify still returns nil
// for a valid signature.
func TestVerifyCollect_ECDSAEquivalence(t *testing.T) {
	key, sig, rrset := sigFixture(t, ECDSAP256SHA256, 256)

	sr, got, err := sig.VerifyCollect(key, rrset)
	if err != nil || !got {
		t.Fatalf("VerifyCollect(valid): got=%v err=%v, want true/nil", got, err)
	}
	if len(sr.R) == 0 || len(sr.S) == 0 || len(sr.Hash) == 0 {
		t.Fatalf("VerifyCollect returned an empty SigResult: %+v", sr)
	}

	ch := make(chan SigResult, 1)
	SigSink = ch
	defer func() { SigSink = nil }()
	if err := sig.Verify(key, rrset); err != nil {
		t.Fatalf("Verify(valid): %v", err)
	}
	var viaSink SigResult
	select {
	case viaSink = <-ch:
	default:
		t.Fatal("Verify emitted nothing on SigSink")
	}
	if !reflect.DeepEqual(viaSink, sr) {
		t.Errorf("SigSink result != VerifyCollect result:\n sink=%+v\n coll=%+v", viaSink, sr)
	}
}

// TestVerifyCollect_EdDSAEmitsNonceHash proves the EdDSA arm attaches the k=h
// dropped-prefix nonce candidate (eddsa_nonce_hash) to the emitted SigResult, at
// the encoding width, while the ECDSA arm leaves it empty (ECDSA uses msg_hash as
// its own candidate; a stray value would make the k=h check misread). The exact
// value is pinned separately in eddsa_test.go against the raw primitive.
func TestVerifyCollect_EdDSAEmitsNonceHash(t *testing.T) {
	key, sig, rrset := sigFixture(t, ED25519, 256)
	sr, got, err := sig.VerifyCollect(key, rrset)
	if err != nil || !got {
		t.Fatalf("VerifyCollect(Ed25519): got=%v err=%v", got, err)
	}
	if len(sr.NonceHash) != 32 {
		t.Fatalf("Ed25519 NonceHash width = %d, want 32", len(sr.NonceHash))
	}
	allZero := true
	for _, b := range sr.NonceHash {
		if b != 0 {
			allZero = false
			break
		}
	}
	if allZero {
		t.Error("Ed25519 NonceHash is all-zero — candidate was not computed")
	}

	ecKey, ecSig, ecSet := sigFixture(t, ECDSAP256SHA256, 256)
	ecSr, got, err := ecSig.VerifyCollect(ecKey, ecSet)
	if err != nil || !got {
		t.Fatalf("VerifyCollect(ECDSA): got=%v err=%v", got, err)
	}
	if len(ecSr.NonceHash) != 0 {
		t.Errorf("ECDSA NonceHash must be empty, got %d bytes", len(ecSr.NonceHash))
	}
}

// TestVerifyCollect_EmitsBeforeCheck: a signature that reaches the ECDSA arm but
// fails the crypto check still emits (got=true) and reports ErrSig — the engine
// keeps a result only when err==nil && got, so this one is correctly dropped.
func TestVerifyCollect_EmitsBeforeCheck(t *testing.T) {
	key, sig, rrset := sigFixture(t, ECDSAP256SHA256, 256)
	raw, err := base64.StdEncoding.DecodeString(sig.Signature)
	if err != nil {
		t.Fatal(err)
	}
	raw[len(raw)-1] ^= 0xff // corrupt s: reaches the arm, fails ecdsa.Verify
	sig.Signature = base64.StdEncoding.EncodeToString(raw)

	_, got, verr := sig.VerifyCollect(key, rrset)
	if !got {
		t.Error("expected emit BEFORE the verify check (got=false)")
	}
	if !errors.Is(verr, ErrSig) {
		t.Errorf("expected ErrSig for a corrupted signature, got %v", verr)
	}
}

// TestVerifyCollect_RSANoEmit: the RSA arm verifies without emitting, so a valid
// RSA signature yields err==nil but got==false — and the engine's keep-iff
// (err==nil && got) drops it, exactly as the old drain-based path did.
func TestVerifyCollect_RSANoEmit(t *testing.T) {
	key, sig, rrset := sigFixture(t, RSASHA256, 2048)
	_, got, err := sig.VerifyCollect(key, rrset)
	if err != nil {
		t.Fatalf("VerifyCollect(valid RSA): %v", err)
	}
	if got {
		t.Error("RSA arm must not emit a SigResult (got should be false)")
	}
}

// TestVerify_NilSinkEdDSAPreservesErrSig is the HIGH-1 guard: with SigSink==nil,
// a malformed EdDSA signature must return the pristine ErrSig, NOT eddsaSigWire's
// encoding error — the guard-dispatch in Verify keeps emit==nil ⇔ SigSink==nil,
// so eddsaSigWire never runs on the standalone path. VerifyCollect, whose emit is
// always set, DOES run eddsaSigWire and surfaces that encoding error with
// got==false (the engine drops it since err!=nil).
func TestVerify_NilSinkEdDSAPreservesErrSig(t *testing.T) {
	SigSink = nil // standalone path
	key, sig, rrset := sigFixture(t, ED25519, 256)
	sig.Signature = base64.StdEncoding.EncodeToString(make([]byte, 10)) // too short for eddsaSigWire

	if err := sig.Verify(key, rrset); !errors.Is(err, ErrSig) {
		t.Fatalf("nil-sink Verify: got %v, want ErrSig (eddsaSigWire must not run when SigSink==nil)", err)
	}

	_, got, err := sig.VerifyCollect(key, rrset)
	if got {
		t.Error("malformed EdDSA: emit must not fire (eddsaSigWire errors first)")
	}
	if err == nil || errors.Is(err, ErrSig) {
		t.Fatalf("VerifyCollect(malformed EdDSA): got err=%v, want the eddsaSigWire encoding error", err)
	}
}
