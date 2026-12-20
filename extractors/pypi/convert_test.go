package main

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"math/big"
	"testing"
	"time"

	bnv1 "bn/schemas/gen/go/biased_nonces/v1"
)

func selfSignedCert(t *testing.T, pub crypto.PublicKey, signer crypto.Signer) []byte {
	t.Helper()
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "sigstore-test"},
		NotBefore:    time.Unix(1600000000, 0),
		NotAfter:     time.Unix(2000000000, 0),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, pub, signer)
	if err != nil {
		t.Fatal(err)
	}
	return der
}

func buildECDSAAttestation(t *testing.T, curve elliptic.Curve, statement []byte) (attestation, *ecdsa.PrivateKey, []byte) {
	t.Helper()
	key, err := ecdsa.GenerateKey(curve, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ci, err := curveFromECKey(&key.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	h := ci.hash.New()
	h.Write(pae([]byte(inTotoPayloadType), statement))
	digest := h.Sum(nil)
	der, err := ecdsa.SignASN1(rand.Reader, key, digest)
	if err != nil {
		t.Fatal(err)
	}
	certDER := selfSignedCert(t, &key.PublicKey, key)
	enc := base64.StdEncoding.EncodeToString
	att := attestation{}
	att.Envelope.Signature = enc(der)
	att.Envelope.Statement = enc(statement)
	att.VerificationMaterial.Certificate = enc(certDER)
	att.VerificationMaterial.TransparencyEntries = []transparencyEntry{{LogIndex: "987654"}}
	return att, key, digest
}

func TestExtractAttestation_happyP256(t *testing.T) {
	statement := []byte(`{"_type":"https://in-toto.io/Statement/v1","subject":[]}`)
	att, key, digest := buildECDSAAttestation(t, elliptic.P256(), statement)

	e, ok, err := extractAttestation(att, "proj/1.0/proj-1.0.tar.gz", 1700000000)
	if err != nil {
		t.Fatalf("extractAttestation: %v", err)
	}
	if !ok {
		t.Fatal("expected ok=true")
	}
	wantPub := elliptic.MarshalCompressed(elliptic.P256(), key.X, key.Y)
	if !bytes.Equal(e.Pubkey, wantPub) {
		t.Errorf("pubkey mismatch")
	}
	if e.Curve != bnv1.Curve_CURVE_SECP256R1 || e.Algo != bnv1.Algo_ALGO_ECDSA || e.Source != pypiSourceName {
		t.Errorf("header wrong: curve=%v algo=%v source=%q", e.Curve, e.Algo, e.Source)
	}
	if len(e.Signature.MsgHash) != 32 || len(e.Signature.R) != 32 || len(e.Signature.S) != 32 {
		t.Errorf("widths = %d/%d/%d, want 32/32/32", len(e.Signature.MsgHash), len(e.Signature.R), len(e.Signature.S))
	}
	if !bytes.Equal(e.Signature.MsgHash, digest) {
		t.Errorf("msg_hash = %x, want digest %x", e.Signature.MsgHash, digest)
	}
	if !ecdsa.Verify(&key.PublicKey, digest,
		new(big.Int).SetBytes(e.Signature.R), new(big.Int).SetBytes(e.Signature.S)) {
		t.Error("emitted (r,s) does not verify against the digest")
	}
	if e.Signature.Metadata["artifact"] != "proj/1.0/proj-1.0.tar.gz" {
		t.Errorf("artifact metadata = %q", e.Signature.Metadata["artifact"])
	}
	if e.Signature.Metadata["transparency_log_index"] != "987654" {
		t.Errorf("tlog metadata = %q", e.Signature.Metadata["transparency_log_index"])
	}
}

func TestExtractAttestation_happyP521(t *testing.T) {
	att, key, digest := buildECDSAAttestation(t, elliptic.P521(), []byte("p521-statement"))
	e, ok, err := extractAttestation(att, "p/2/p.whl", 0)
	if err != nil || !ok {
		t.Fatalf("extractAttestation: ok=%v err=%v", ok, err)
	}
	if len(e.Signature.MsgHash) != 66 || len(e.Signature.R) != 66 || len(e.Signature.S) != 66 {
		t.Fatalf("P-521 widths = %d/%d/%d, want 66/66/66",
			len(e.Signature.MsgHash), len(e.Signature.R), len(e.Signature.S))
	}
	wantHash := append([]byte{0, 0}, digest...)
	if !bytes.Equal(e.Signature.MsgHash, wantHash) {
		t.Errorf("msg_hash = %x, want %x", e.Signature.MsgHash, wantHash)
	}
	if !ecdsa.Verify(&key.PublicKey, digest,
		new(big.Int).SetBytes(e.Signature.R), new(big.Int).SetBytes(e.Signature.S)) {
		t.Error("P-521 emitted signature does not verify against the digest")
	}
	if _, present := e.Signature.Metadata["ts"]; present {
		t.Error("ts=0 should be omitted from metadata")
	}
}

func TestExtractAttestation_skipsNonECDSA(t *testing.T) {
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	certDER := selfSignedCert(t, &rsaKey.PublicKey, rsaKey)
	enc := base64.StdEncoding.EncodeToString
	att := attestation{}
	att.Envelope.Signature = enc([]byte("ignored"))
	att.Envelope.Statement = enc([]byte("ignored"))
	att.VerificationMaterial.Certificate = enc(certDER)

	_, ok, err := extractAttestation(att, "a/b/c", 0)
	if err != nil {
		t.Fatalf("non-ECDSA should be a clean skip, not an error: %v", err)
	}
	if ok {
		t.Fatal("expected ok=false for an RSA attestation")
	}
}

func TestExtractAttestation_rejectsTamperedStatement(t *testing.T) {
	att, _, _ := buildECDSAAttestation(t, elliptic.P256(), []byte("original"))
	att.Envelope.Statement = base64.StdEncoding.EncodeToString([]byte("tampered"))
	if _, _, err := extractAttestation(att, "a/b/c", 0); err == nil {
		t.Fatal("expected verification failure on a tampered statement")
	}
}

func TestExtractAttestation_rejectsMissingCertificate(t *testing.T) {
	att, _, _ := buildECDSAAttestation(t, elliptic.P256(), []byte("x"))
	att.VerificationMaterial.Certificate = ""
	if _, _, err := extractAttestation(att, "a/b/c", 0); err == nil {
		t.Fatal("expected error for a missing certificate")
	}
}
