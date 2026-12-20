package main

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"testing"

	bnv1 "bn/schemas/gen/go/biased_nonces/v1"
)

func TestCurveFromECKey(t *testing.T) {
	for _, tc := range []struct {
		name      string
		curve     elliptic.Curve
		wantProto bnv1.Curve
		wantField int
		wantQlen  int
		wantHash  crypto.Hash
	}{
		{"p256", elliptic.P256(), bnv1.Curve_CURVE_SECP256R1, 32, 256, crypto.SHA256},
		{"p384", elliptic.P384(), bnv1.Curve_CURVE_SECP384R1, 48, 384, crypto.SHA384},
		{"p521", elliptic.P521(), bnv1.Curve_CURVE_SECP521R1, 66, 521, crypto.SHA512},
	} {
		t.Run(tc.name, func(t *testing.T) {
			key, err := ecdsa.GenerateKey(tc.curve, rand.Reader)
			if err != nil {
				t.Fatal(err)
			}
			ci, err := curveFromECKey(&key.PublicKey)
			if err != nil {
				t.Fatalf("curveFromECKey: %v", err)
			}
			if ci.proto != tc.wantProto || ci.fieldBytes != tc.wantField || ci.qlenBits != tc.wantQlen || ci.hash != tc.wantHash {
				t.Errorf("got {proto:%v field:%d qlen:%d hash:%v}, want {proto:%v field:%d qlen:%d hash:%v}",
					ci.proto, ci.fieldBytes, ci.qlenBits, ci.hash, tc.wantProto, tc.wantField, tc.wantQlen, tc.wantHash)
			}
		})
	}
}

func TestCurveFromECKey_unknownRejected(t *testing.T) {
	if _, err := curveFromECKey(&ecdsa.PublicKey{Curve: nil}); err == nil {
		t.Fatal("expected error for a nil/unknown curve")
	}
}
