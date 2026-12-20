package openintel

import (
	"bytes"
	"crypto"
	"testing"

	"github.com/zmap/dns"
)

func sigFixtureSR(t *testing.T, algo uint8, bits int) dns.SigResult {
	t.Helper()
	key := &dns.DNSKEY{
		Hdr:       dns.RR_Header{Name: "example.", Rrtype: dns.TypeDNSKEY, Class: dns.ClassINET, Ttl: 3600},
		Flags:     256,
		Protocol:  3,
		Algorithm: algo,
	}
	priv, err := key.Generate(bits)
	if err != nil {
		t.Fatalf("Generate(algo=%d): %v", algo, err)
	}
	rr, err := dns.NewRR("example. 3600 IN A 192.0.2.1")
	if err != nil {
		t.Fatal(err)
	}
	sig := &dns.RRSIG{
		Hdr:         dns.RR_Header{Name: "example.", Rrtype: dns.TypeRRSIG, Class: dns.ClassINET, Ttl: 3600},
		TypeCovered: dns.TypeA,
		Algorithm:   algo,
		Labels:      uint8(dns.CountLabel("example.")),
		OrigTtl:     3600,
		Inception:   1700000000,
		Expiration:  1800000000,
		KeyTag:      key.KeyTag(),
		SignerName:  "example.",
	}
	if err := sig.Sign(priv.(crypto.Signer), []dns.RR{rr}); err != nil {
		t.Fatalf("Sign(algo=%d): %v", algo, err)
	}
	rr.Header().Ttl = sig.OrigTtl
	sr, emitted, err := sig.VerifyCollect(key, []dns.RR{rr})
	if err != nil || !emitted {
		t.Fatalf("VerifyCollect(algo=%d): emitted=%v err=%v", algo, emitted, err)
	}
	return sr
}

func TestConvertEdDSA_SetsNonceHash(t *testing.T) {
	sr := sigFixtureSR(t, dns.ED25519, 256)
	entry, err := ConvertSigResult(sr)
	if err != nil {
		t.Fatalf("ConvertSigResult: %v", err)
	}
	if len(entry.signature.EddsaNonceHash) != 32 {
		t.Fatalf("EddsaNonceHash width = %d, want 32", len(entry.signature.EddsaNonceHash))
	}
	if !bytes.Equal(entry.signature.EddsaNonceHash, sr.NonceHash) {
		t.Errorf("EddsaNonceHash = %x, want the seam's NonceHash %x", entry.signature.EddsaNonceHash, sr.NonceHash)
	}
}

func TestConvertECDSA_NoNonceHash(t *testing.T) {
	sr := sigFixtureSR(t, dns.ECDSAP256SHA256, 256)
	entry, err := ConvertSigResult(sr)
	if err != nil {
		t.Fatalf("ConvertSigResult(ECDSA): %v", err)
	}
	if len(entry.signature.EddsaNonceHash) != 0 {
		t.Errorf("ECDSA EddsaNonceHash must be empty, got %d bytes", len(entry.signature.EddsaNonceHash))
	}
}
