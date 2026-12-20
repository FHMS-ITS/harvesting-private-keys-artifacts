package main

import (
	"bytes"
	"encoding/base64"
	"testing"

	bnv1 "bn/schemas/gen/go/biased_nonces/v1"

	"github.com/zmap/dns"
)

func makeEdDSASigResult(algo uint8, name string, keyFlags uint16, width int) dns.SigResult {
	aEnc := bytes.Repeat([]byte{0xA1}, width)
	return dns.SigResult{
		Name:      name,
		KeyType:   keyFlags,
		Algo:      algo,
		PublicKey: base64.StdEncoding.EncodeToString(aEnc),
		Curve:     dns.AlgorithmToString[algo],
		R:         bytes.Repeat([]byte{0x11}, width),
		S:         bytes.Repeat([]byte{0x22}, width),
		Hash:      bytes.Repeat([]byte{0x33}, width),
	}
}

func TestConvert_EdDSA_Ed25519(t *testing.T) {
	sr := makeEdDSASigResult(dns.ED25519, "example.com.", 257, 32)
	got, err := ConvertSigResult(sr)
	if err != nil {
		t.Fatalf("ConvertSigResult: %v", err)
	}
	if got.curve != bnv1.Curve_CURVE_EDWARDS25519 {
		t.Errorf("curve = %v, want CURVE_EDWARDS25519", got.curve)
	}
	if got.algo != bnv1.Algo_ALGO_EDDSA {
		t.Errorf("algo = %v, want ALGO_EDDSA", got.algo)
	}
	if got.source != "dnssec" {
		t.Errorf("source = %q, want %q", got.source, "dnssec")
	}
	if len(got.pubkey) != 32 {
		t.Fatalf("pubkey length = %d, want 32 (raw A_enc)", len(got.pubkey))
	}
	if !bytes.Equal(got.pubkey, bytes.Repeat([]byte{0xA1}, 32)) {
		t.Errorf("pubkey was transformed; want raw A_enc verbatim")
	}
	if got.pubkeyMetadata["algorithm"] != "15" {
		t.Errorf("metadata[algorithm] = %q, want %q (Ed25519)", got.pubkeyMetadata["algorithm"], "15")
	}
	if got.pubkeyMetadata["flags"] != "257" {
		t.Errorf("metadata[flags] = %q, want %q", got.pubkeyMetadata["flags"], "257")
	}
	if got.pubkeyMetadata["zone"] != "example.com." {
		t.Errorf("metadata[zone] = %q, want %q", got.pubkeyMetadata["zone"], "example.com.")
	}
	if got.signature == nil {
		t.Fatal("signature is nil")
	}
	if !bytes.Equal(got.signature.MsgHash, sr.Hash) || !bytes.Equal(got.signature.R, sr.R) || !bytes.Equal(got.signature.S, sr.S) {
		t.Errorf("signature fields not passed through verbatim")
	}
	if len(got.signature.MsgHash) != 32 || len(got.signature.R) != 32 || len(got.signature.S) != 32 {
		t.Errorf("signature widths wrong: msg_hash=%d r=%d s=%d", len(got.signature.MsgHash), len(got.signature.R), len(got.signature.S))
	}
}

func TestConvert_EdDSA_Ed448(t *testing.T) {
	sr := makeEdDSASigResult(dns.ED448, "iana.org.", 257, 57)
	got, err := ConvertSigResult(sr)
	if err != nil {
		t.Fatalf("ConvertSigResult: %v", err)
	}
	if got.curve != bnv1.Curve_CURVE_EDWARDS448 {
		t.Errorf("curve = %v, want CURVE_EDWARDS448", got.curve)
	}
	if got.algo != bnv1.Algo_ALGO_EDDSA {
		t.Errorf("algo = %v, want ALGO_EDDSA", got.algo)
	}
	if len(got.pubkey) != 57 {
		t.Fatalf("pubkey length = %d, want 57 (raw A_enc)", len(got.pubkey))
	}
	if got.pubkeyMetadata["algorithm"] != "16" {
		t.Errorf("metadata[algorithm] = %q, want %q (Ed448)", got.pubkeyMetadata["algorithm"], "16")
	}
	if len(got.signature.MsgHash) != 57 || len(got.signature.R) != 57 || len(got.signature.S) != 57 {
		t.Errorf("signature widths wrong: msg_hash=%d r=%d s=%d", len(got.signature.MsgHash), len(got.signature.R), len(got.signature.S))
	}
}

func TestConvert_EdDSA_RejectsWrongWidths(t *testing.T) {
	base := func() dns.SigResult { return makeEdDSASigResult(dns.ED25519, "example.com.", 257, 32) }

	cases := map[string]func(*dns.SigResult){
		"short R":      func(sr *dns.SigResult) { sr.R = sr.R[:31] },
		"long S":       func(sr *dns.SigResult) { sr.S = append(sr.S, 0x00) },
		"short e/hash": func(sr *dns.SigResult) { sr.Hash = sr.Hash[:16] },
		"short A_enc": func(sr *dns.SigResult) {
			sr.PublicKey = base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{0xA1}, 31))
		},
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			sr := base()
			mutate(&sr)
			if _, err := ConvertSigResult(sr); err == nil {
				t.Fatalf("%s should be rejected", name)
			}
		})
	}
}

func TestConvert_RejectsUnknownAlgo(t *testing.T) {
	for _, algo := range []uint8{0, 8, 99} {
		sr := makeEdDSASigResult(dns.ED25519, "example.com.", 257, 32)
		sr.Algo = algo
		if _, err := ConvertSigResult(sr); err == nil {
			t.Errorf("algo %d should be rejected", algo)
		}
	}
}
