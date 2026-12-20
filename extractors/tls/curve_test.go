package main

import (
	"crypto/elliptic"
	"testing"

	bnv1 "bn/schemas/gen/go/biased_nonces/v1"
)

func TestCurveFromTLSName(t *testing.T) {
	for _, tc := range []struct {
		name      string
		tlsName   string
		wantProto bnv1.Curve
		wantCurve elliptic.Curve
		wantField int
		wantQlen  int
	}{
		{"p256", "P-256", bnv1.Curve_CURVE_SECP256R1, elliptic.P256(), 32, 256},
		{"p384", "P-384", bnv1.Curve_CURVE_SECP384R1, elliptic.P384(), 48, 384},
		{"p521", "P-521", bnv1.Curve_CURVE_SECP521R1, elliptic.P521(), 66, 521},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ci, err := curveFromTLSName(tc.tlsName)
			if err != nil {
				t.Fatalf("curveFromTLSName(%q): unexpected error: %v", tc.tlsName, err)
			}
			if ci.proto != tc.wantProto {
				t.Errorf("proto = %v, want %v", ci.proto, tc.wantProto)
			}
			if ci.curve != tc.wantCurve {
				t.Errorf("curve = %v, want %v", ci.curve.Params().Name, tc.wantCurve.Params().Name)
			}
			if ci.fieldBytes != tc.wantField {
				t.Errorf("fieldBytes = %d, want %d", ci.fieldBytes, tc.wantField)
			}
			if ci.qlenBits != tc.wantQlen {
				t.Errorf("qlenBits = %d, want %d", ci.qlenBits, tc.wantQlen)
			}
		})
	}
}

func TestCurveFromTLSName_unknownRejected(t *testing.T) {
	for _, bad := range []string{"", "P-192", "secp256k1", "Curve25519", "P256"} {
		if _, err := curveFromTLSName(bad); err == nil {
			t.Errorf("curveFromTLSName(%q): expected error, got nil", bad)
		}
	}
}
