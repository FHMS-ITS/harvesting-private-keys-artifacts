package openintel

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"testing"

	"github.com/zmap/dns"
)

func TestEcdsaQlenAndLeftPad(t *testing.T) {
	if got := ecdsaQlen(13); got != 32 {
		t.Errorf("ecdsaQlen(13) = %d, want 32", got)
	}
	if got := ecdsaQlen(14); got != 48 {
		t.Errorf("ecdsaQlen(14) = %d, want 48", got)
	}
	for _, alg := range []int32{8, 15, 16, 0} {
		if got := ecdsaQlen(alg); got != 0 {
			t.Errorf("ecdsaQlen(%d) = %d, want 0 (non-ECDSA)", alg, got)
		}
	}

	if got := leftPadZero([]byte{1, 2, 3}, 5); !bytes.Equal(got, []byte{0, 0, 1, 2, 3}) {
		t.Errorf("leftPadZero short = %v", got)
	}
	exact := []byte{1, 2, 3}
	if got := leftPadZero(exact, 3); !bytes.Equal(got, exact) {
		t.Errorf("leftPadZero exact = %v", got)
	}
	long := []byte{1, 2, 3, 4}
	if got := leftPadZero(long, 3); !bytes.Equal(got, long) {
		t.Errorf("leftPadZero over-width must be unchanged, got %v", got)
	}
}

func TestReconstructRRSIG_RecoversStrippedSignature(t *testing.T) {
	priv, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	x := priv.PublicKey.X.FillBytes(make([]byte, 48))
	y := priv.PublicKey.Y.FillBytes(make([]byte, 48))
	dnskey, err := reconstructDNSKEY(Row{
		ResponseType: "DNSKEY", ResponseName: "example.",
		DNSKEYAlgorithm: 14, DNSKEYFlags: 256, DNSKEYProtocol: 3,
		DNSKEYEccX: hex.EncodeToString(x), DNSKEYEccY: hex.EncodeToString(y),
	})
	if err != nil {
		t.Fatal(err)
	}

	rr, err := dns.NewRR("example. 3600 IN A 192.0.2.1")
	if err != nil {
		t.Fatal(err)
	}
	base := dns.RRSIG{
		Hdr:         hdr("example.", dns.TypeRRSIG),
		TypeCovered: dns.TypeA, Algorithm: dns.ECDSAP384SHA384,
		Labels: uint8(dns.CountLabel("example.")), OrigTtl: 3600,
		Inception: 1700000000, Expiration: 1800000000,
		KeyTag: dnskey.KeyTag(), SignerName: "example.",
	}
	var raw []byte
	for i := 0; i < 200000; i++ {
		sig := base
		if err := sig.Sign(priv, []dns.RR{rr}); err != nil {
			t.Fatal(err)
		}
		b, err := base64.StdEncoding.DecodeString(sig.Signature)
		if err != nil {
			t.Fatal(err)
		}
		if len(b) == 96 && b[0] == 0 {
			raw = b
			break
		}
	}
	if raw == nil {
		t.Fatal("no leading-zero-R signature produced (astronomically unlikely)")
	}
	stripped := raw[1:]

	rrsig, err := reconstructRRSIG(Row{
		ResponseType: "RRSIG", ResponseName: "example.",
		RRSIGTypeCovered: "A", RRSIGAlgorithm: 14,
		RRSIGLabels: int32(dns.CountLabel("example.")), RRSIGOrigTTL: 3600,
		RRSIGInception: 1700000000, RRSIGExpiration: 1800000000,
		RRSIGKeyTag: int32(dnskey.KeyTag()), RRSIGSignerName: "example.",
		RRSIGSignature: hex.EncodeToString(stripped),
	})
	if err != nil {
		t.Fatal(err)
	}
	got, err := base64.StdEncoding.DecodeString(rrsig.Signature)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 96 || !bytes.Equal(got, raw) {
		t.Fatalf("padded signature width=%d equal=%v, want 96 and byte-equal to the original", len(got), bytes.Equal(got, raw))
	}

	rr.Header().Ttl = rrsig.OrigTtl
	sr, emitted, verr := rrsig.VerifyCollect(dnskey, []dns.RR{rr})
	if verr != nil || !emitted {
		t.Fatalf("VerifyCollect after pad: emitted=%v err=%v", emitted, verr)
	}
	entry, err := ConvertSigResult(sr)
	if err != nil {
		t.Fatalf("ConvertSigResult after pad: %v (the pad must restore the 48-byte width)", err)
	}
	if len(entry.signature.R) != 48 || len(entry.signature.S) != 48 {
		t.Errorf("converted R/S widths = %d/%d, want 48/48", len(entry.signature.R), len(entry.signature.S))
	}
}

func TestReconstructDNSKEY_RecoversStrippedCoordinate(t *testing.T) {
	var x, y []byte
	for i := 0; i < 200000; i++ {
		priv, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		xb := priv.PublicKey.X.FillBytes(make([]byte, 48))
		if xb[0] == 0 {
			x = xb
			y = priv.PublicKey.Y.FillBytes(make([]byte, 48))
			break
		}
	}
	if x == nil {
		t.Fatal("no leading-zero-X key produced (astronomically unlikely)")
	}

	full, err := reconstructDNSKEY(Row{
		ResponseType: "DNSKEY", ResponseName: "example.",
		DNSKEYAlgorithm: 14, DNSKEYFlags: 256, DNSKEYProtocol: 3,
		DNSKEYEccX: hex.EncodeToString(x), DNSKEYEccY: hex.EncodeToString(y),
	})
	if err != nil {
		t.Fatal(err)
	}
	stripped, err := reconstructDNSKEY(Row{
		ResponseType: "DNSKEY", ResponseName: "example.",
		DNSKEYAlgorithm: 14, DNSKEYFlags: 256, DNSKEYProtocol: 3,
		DNSKEYEccX: hex.EncodeToString(x[1:]), DNSKEYEccY: hex.EncodeToString(y),
	})
	if err != nil {
		t.Fatal(err)
	}
	if full.PublicKey != stripped.PublicKey {
		t.Error("stripped X coordinate did not reconstruct to the full-width key wire")
	}
	if full.KeyTag() != stripped.KeyTag() {
		t.Errorf("KeyTag differs after stripping: full=%d stripped=%d (signatures would keytag-miss)", full.KeyTag(), stripped.KeyTag())
	}
}
