package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"math/big"
	"testing"

	bnv1 "bn/schemas/gen/go/biased_nonces/v1"
)

func signRecord(t *testing.T, tlsName string, digest []byte) (tlsRecord, *ecdsa.PrivateKey) {
	t.Helper()
	ci, err := curveFromTLSName(tlsName)
	if err != nil {
		t.Fatal(err)
	}
	key, err := ecdsa.GenerateKey(ci.curve, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := ecdsa.SignASN1(rand.Reader, key, digest)
	if err != nil {
		t.Fatal(err)
	}
	rec := tlsRecord{
		curveName:  tlsName,
		pubkey:     elliptic.Marshal(ci.curve, key.X, key.Y), //nolint:staticcheck
		digest:     digest,
		derSig:     der,
		ip:         "203.0.113.7",
		domain:     "example.com",
		timestamp:  1717600000,
		tlsVersion: "1.2",
	}
	return rec, key
}

func TestConvertRecord_happyP256(t *testing.T) {
	digest := sha256.Sum256([]byte("server key exchange transcript"))
	rec, key := signRecord(t, "P-256", digest[:])

	e, err := convertRecord(rec)
	if err != nil {
		t.Fatalf("convertRecord: %v", err)
	}

	ci, _ := curveFromTLSName("P-256")
	wantPub := elliptic.MarshalCompressed(ci.curve, key.X, key.Y)
	if !bytes.Equal(e.Pubkey, wantPub) {
		t.Errorf("pubkey = %x, want %x", e.Pubkey, wantPub)
	}
	if e.Curve != bnv1.Curve_CURVE_SECP256R1 {
		t.Errorf("curve = %v", e.Curve)
	}
	if e.Algo != bnv1.Algo_ALGO_ECDSA {
		t.Errorf("algo = %v", e.Algo)
	}
	if e.Source != tlsSourceName {
		t.Errorf("source = %q", e.Source)
	}
	if !bytes.Equal(e.Signature.MsgHash, digest[:]) {
		t.Errorf("msg_hash = %x, want %x", e.Signature.MsgHash, digest[:])
	}
	if len(e.Signature.R) != 32 || len(e.Signature.S) != 32 {
		t.Errorf("r/s widths = %d/%d, want 32/32", len(e.Signature.R), len(e.Signature.S))
	}
	if !ecdsa.Verify(&key.PublicKey, e.Signature.MsgHash,
		new(big.Int).SetBytes(e.Signature.R), new(big.Int).SetBytes(e.Signature.S)) {
		t.Error("emitted (r,s,msg_hash) does not verify")
	}
	if e.Signature.Metadata["domain"] != "example.com" || e.Signature.Metadata["ip"] != "203.0.113.7" {
		t.Errorf("metadata = %v", e.Signature.Metadata)
	}
}

func TestConvertRecord_happyP521_leftpad(t *testing.T) {
	digest := sha512.Sum512([]byte("p521 transcript"))
	rec, key := signRecord(t, "P-521", digest[:])

	e, err := convertRecord(rec)
	if err != nil {
		t.Fatalf("convertRecord: %v", err)
	}
	if len(e.Signature.MsgHash) != 66 || len(e.Signature.R) != 66 || len(e.Signature.S) != 66 {
		t.Fatalf("P-521 widths = %d/%d/%d, want 66/66/66",
			len(e.Signature.MsgHash), len(e.Signature.R), len(e.Signature.S))
	}
	wantHash := append([]byte{0, 0}, digest[:]...)
	if !bytes.Equal(e.Signature.MsgHash, wantHash) {
		t.Errorf("msg_hash = %x, want %x", e.Signature.MsgHash, wantHash)
	}
	if !ecdsa.Verify(&key.PublicKey, digest[:],
		new(big.Int).SetBytes(e.Signature.R), new(big.Int).SetBytes(e.Signature.S)) {
		t.Error("emitted (r,s) does not verify against original digest")
	}
}

func TestConvertRecord_rejectsTamperedSignature(t *testing.T) {
	digest := sha256.Sum256([]byte("good"))
	rec, _ := signRecord(t, "P-256", digest[:])
	rec.digest = bytes.Clone(rec.digest)
	rec.digest[0] ^= 0xFF
	if _, err := convertRecord(rec); err == nil {
		t.Fatal("expected verification failure, got nil")
	}
}

func TestConvertRecord_rejectsImplausibleDigestWidth(t *testing.T) {
	rec, _ := signRecord(t, "P-256", make([]byte, 130))
	if _, err := convertRecord(rec); err == nil {
		t.Fatal("expected width-guard error for 130-byte digest, got nil")
	}
}

func TestConvertRecord_rejectsUnknownCurve(t *testing.T) {
	digest := sha256.Sum256([]byte("x"))
	rec, _ := signRecord(t, "P-256", digest[:])
	rec.curveName = "secp256k1"
	if _, err := convertRecord(rec); err == nil {
		t.Fatal("expected unknown-curve error, got nil")
	}
}

func TestConvertRecord_rejectsMalformedDER(t *testing.T) {
	digest := sha256.Sum256([]byte("x"))
	rec, _ := signRecord(t, "P-256", digest[:])
	rec.derSig = []byte{0x30, 0x05, 0x02, 0x01, 0x01}
	if _, err := convertRecord(rec); err == nil {
		t.Fatal("expected DER decode error, got nil")
	}
}
