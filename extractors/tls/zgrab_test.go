package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"testing"
)

type hsParams struct {
	tls13     bool
	keyAlgo   string
	curve     string
	pubB64    string
	digestB64 string
	sigB64    string
	omitKey   bool
}

func buildHandshakeLine(t *testing.T, p hsParams) []byte {
	t.Helper()
	sh := map[string]any{"version": map[string]any{"name": "TLSv1.2"}}
	if p.tls13 {
		sh["supported_versions"] = map[string]any{"selected_version": map[string]any{"name": "TLSv1.3"}}
	}
	ski := map[string]any{"key_algorithm": map[string]any{"name": p.keyAlgo}}
	if p.keyAlgo == "ECDSA" && !p.omitKey {
		ski["ecdsa_public_key"] = map[string]any{"curve": p.curve, "pub": p.pubB64}
	}
	hl := map[string]any{
		"server_hello": sh,
		"server_certificates": map[string]any{
			"certificate": map[string]any{"parsed": map[string]any{"subject_key_info": ski}},
		},
	}
	if p.tls13 {
		hl["server_certificate_verify"] = map[string]any{"signed_message": p.digestB64, "signature": p.sigB64}
	} else {
		hl["server_key_exchange"] = map[string]any{"digest": p.digestB64, "signature": map[string]any{"raw": p.sigB64}}
	}
	line := map[string]any{
		"ip":     "198.51.100.9",
		"domain": "host.example",
		"data": map[string]any{"tls": map[string]any{
			"timestamp": "2024-06-05T12:00:00Z",
			"result":    map[string]any{"handshake_log": hl},
		}},
	}
	b, err := json.Marshal(line)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func ecdsaFixture(t *testing.T, tlsName string) (pubB64, digestB64, sigB64 string) {
	t.Helper()
	ci, err := curveFromTLSName(tlsName)
	if err != nil {
		t.Fatal(err)
	}
	key, err := ecdsa.GenerateKey(ci.curve, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256([]byte("transcript"))
	der, err := ecdsa.SignASN1(rand.Reader, key, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	uncompressed := elliptic.Marshal(ci.curve, key.X, key.Y) //nolint:staticcheck
	enc := base64.StdEncoding.EncodeToString
	return enc(uncompressed), enc(digest[:]), enc(der)
}

func TestParseZgrabLine_tls12(t *testing.T) {
	pub, dig, sig := ecdsaFixture(t, "P-256")
	line := buildHandshakeLine(t, hsParams{keyAlgo: "ECDSA", curve: "P-256", pubB64: pub, digestB64: dig, sigB64: sig})

	rec, ok, err := parseZgrabLine(line)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !ok {
		t.Fatal("expected ok=true for an ECDSA TLS 1.2 handshake")
	}
	if rec.curveName != "P-256" || rec.domain != "host.example" || rec.ip != "198.51.100.9" {
		t.Errorf("record fields wrong: %+v", rec)
	}
	if rec.tlsVersion != "1.2" {
		t.Errorf("tlsVersion = %q, want 1.2", rec.tlsVersion)
	}
	if _, err := convertRecord(rec); err != nil {
		t.Errorf("convertRecord on parsed 1.2 record: %v", err)
	}
}

func TestParseZgrabLine_tls13(t *testing.T) {
	pub, dig, sig := ecdsaFixture(t, "P-256")
	line := buildHandshakeLine(t, hsParams{tls13: true, keyAlgo: "ECDSA", curve: "P-256", pubB64: pub, digestB64: dig, sigB64: sig})

	rec, ok, err := parseZgrabLine(line)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !ok {
		t.Fatal("expected ok=true for an ECDSA TLS 1.3 handshake")
	}
	if rec.tlsVersion != "1.3" {
		t.Errorf("tlsVersion = %q, want 1.3", rec.tlsVersion)
	}
	if _, err := convertRecord(rec); err != nil {
		t.Errorf("convertRecord on parsed 1.3 record: %v", err)
	}
}

func TestParseZgrabLine_skipsNonECDSA(t *testing.T) {
	line := buildHandshakeLine(t, hsParams{keyAlgo: "RSA"})
	_, ok, err := parseZgrabLine(line)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if ok {
		t.Fatal("expected ok=false for an RSA cert")
	}
}

func TestParseZgrabLine_skipsNonHandshake(t *testing.T) {
	_, ok, err := parseZgrabLine([]byte(`{"ip":"1.2.3.4","domain":"x","data":{"tls":{"result":{}}}}`))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if ok {
		t.Fatal("expected ok=false when there is no handshake_log")
	}
}

func TestParseZgrabLine_malformedJSONErrors(t *testing.T) {
	if _, _, err := parseZgrabLine([]byte(`{not json`)); err == nil {
		t.Fatal("expected error for malformed JSON")
	}
}

func TestParseZgrabLine_ecdsaAlgoWithoutKeyErrors(t *testing.T) {
	line := buildHandshakeLine(t, hsParams{keyAlgo: "ECDSA", omitKey: true})
	if _, _, err := parseZgrabLine(line); err == nil {
		t.Fatal("expected error when ECDSA cert lacks ecdsa_public_key")
	}
}
