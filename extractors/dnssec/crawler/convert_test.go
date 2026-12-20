package main

import (
	"bytes"
	"crypto/elliptic"
	"encoding/base64"
	"strconv"
	"testing"

	bnv1 "bn/schemas/gen/go/biased_nonces/v1"

	"github.com/zmap/dns"
)

func makeSigResult(curve elliptic.Curve, name string, keyFlags uint16, sigLen, hashLen int) dns.SigResult {
	byteLen := (curve.Params().BitSize + 7) / 8
	raw := make([]byte, 2*byteLen)
	x := curve.Params().Gx.Bytes()
	y := curve.Params().Gy.Bytes()
	copy(raw[byteLen-len(x):byteLen], x)
	copy(raw[2*byteLen-len(y):], y)

	algo := uint8(dns.ECDSAP256SHA256)
	if curve.Params().BitSize == 384 {
		algo = dns.ECDSAP384SHA384
	}

	return dns.SigResult{
		Name:      name,
		KeyType:   keyFlags,
		Algo:      algo,
		PublicKey: base64.StdEncoding.EncodeToString(raw),
		Curve:     curve.Params().Name,
		R:         bytes.Repeat([]byte{0x11}, sigLen/2),
		S:         bytes.Repeat([]byte{0x22}, sigLen/2),
		Hash:      bytes.Repeat([]byte{0x33}, hashLen),
	}
}

func TestConvert_HappyP256(t *testing.T) {
	sr := makeSigResult(elliptic.P256(), "example.com.", 256, 64, 32)
	got, err := ConvertSigResult(sr)
	if err != nil {
		t.Fatalf("ConvertSigResult: %v", err)
	}
	if got.curve != bnv1.Curve_CURVE_SECP256R1 {
		t.Errorf("curve = %v, want CURVE_SECP256R1", got.curve)
	}
	if got.algo != bnv1.Algo_ALGO_ECDSA {
		t.Errorf("algo = %v, want ALGO_ECDSA", got.algo)
	}
	if got.source != "dnssec" {
		t.Errorf("source = %q, want %q", got.source, "dnssec")
	}
	if len(got.pubkey) != 33 {
		t.Fatalf("pubkey length = %d, want 33 (SEC1 P-256)", len(got.pubkey))
	}
	if got.pubkey[0] != 0x02 && got.pubkey[0] != 0x03 {
		t.Errorf("pubkey prefix = %#x, want 0x02 or 0x03", got.pubkey[0])
	}
	if got.pubkeyMetadata["zone"] != "example.com." {
		t.Errorf("metadata[zone] = %q, want %q", got.pubkeyMetadata["zone"], "example.com.")
	}
	if got.pubkeyMetadata["flags"] != "256" {
		t.Errorf("metadata[flags] = %q, want %q", got.pubkeyMetadata["flags"], "256")
	}
	if got.pubkeyMetadata["algorithm"] != "13" {
		t.Errorf("metadata[algorithm] = %q, want %q (DNSSEC alg 13 = ECDSAP256SHA256)", got.pubkeyMetadata["algorithm"], "13")
	}
	if got.signature == nil {
		t.Fatal("signature is nil")
	}
	if len(got.signature.MsgHash) != 32 || len(got.signature.R) != 32 || len(got.signature.S) != 32 {
		t.Errorf("signature widths wrong: msg_hash=%d r=%d s=%d", len(got.signature.MsgHash), len(got.signature.R), len(got.signature.S))
	}
	if len(got.signature.Metadata) != 0 {
		t.Errorf("per-sig metadata should be empty, got %v", got.signature.Metadata)
	}
}

func TestConvert_HappyP384(t *testing.T) {
	sr := makeSigResult(elliptic.P384(), "iana.org.", 257, 96, 48)
	got, err := ConvertSigResult(sr)
	if err != nil {
		t.Fatalf("ConvertSigResult: %v", err)
	}
	if got.curve != bnv1.Curve_CURVE_SECP384R1 {
		t.Errorf("curve = %v, want CURVE_SECP384R1", got.curve)
	}
	if len(got.pubkey) != 49 {
		t.Fatalf("pubkey length = %d, want 49 (SEC1 P-384)", len(got.pubkey))
	}
	if got.pubkeyMetadata["flags"] != "257" {
		t.Errorf("metadata[flags] = %q, want %q", got.pubkeyMetadata["flags"], "257")
	}
	if got.pubkeyMetadata["algorithm"] != "14" {
		t.Errorf("metadata[algorithm] = %q, want %q (DNSSEC alg 14 = ECDSAP384SHA384)", got.pubkeyMetadata["algorithm"], "14")
	}
	if len(got.signature.MsgHash) != 48 {
		t.Errorf("msg_hash width = %d, want 48", len(got.signature.MsgHash))
	}
}

func TestConvert_RejectsBadBase64(t *testing.T) {
	sr := makeSigResult(elliptic.P256(), "example.com.", 256, 64, 32)
	sr.PublicKey = "not-base64!"
	if _, err := ConvertSigResult(sr); err == nil {
		t.Fatal("expected base64 decode error")
	}
}

func TestConvert_RejectsUnsupportedCurve(t *testing.T) {
	sr := makeSigResult(elliptic.P256(), "example.com.", 256, 64, 32)
	sr.Curve = "P-521"
	if _, err := ConvertSigResult(sr); err == nil {
		t.Fatal("expected unsupported-curve error")
	}
}

func TestConvert_RejectsWrongHashWidth(t *testing.T) {
	for _, n := range []int{31, 33, 0, 48} {
		t.Run("hash_"+strconv.Itoa(n), func(t *testing.T) {
			sr := makeSigResult(elliptic.P256(), "example.com.", 256, 64, n)
			if _, err := ConvertSigResult(sr); err == nil {
				t.Fatalf("hashLen=%d on P-256 should reject", n)
			}
		})
	}
}

func TestConvert_RejectsWrongSigHalfWidth(t *testing.T) {
	sr := makeSigResult(elliptic.P256(), "example.com.", 256, 64, 32)
	sr.R = sr.R[:30]
	if _, err := ConvertSigResult(sr); err == nil {
		t.Fatal("expected sig-half-width error for short R on P-256")
	}
}
