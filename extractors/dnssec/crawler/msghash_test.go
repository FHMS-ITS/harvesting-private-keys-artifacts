package main

import (
	"testing"

	bnv1 "bn/schemas/gen/go/biased_nonces/v1"
)

func TestValidateMsgHashWidth(t *testing.T) {
	for _, tc := range []struct {
		name    string
		curve   bnv1.Curve
		hashLen int
		wantErr bool
	}{
		{"P256_correct", bnv1.Curve_CURVE_SECP256R1, 32, false},
		{"P256_too_short", bnv1.Curve_CURVE_SECP256R1, 31, true},
		{"P256_too_long", bnv1.Curve_CURVE_SECP256R1, 33, true},
		{"P256_zero", bnv1.Curve_CURVE_SECP256R1, 0, true},

		{"P384_correct", bnv1.Curve_CURVE_SECP384R1, 48, false},
		{"P384_too_short", bnv1.Curve_CURVE_SECP384R1, 47, true},
		{"P384_too_long", bnv1.Curve_CURVE_SECP384R1, 49, true},

		{"unspecified_curve_rejects", bnv1.Curve_CURVE_UNSPECIFIED, 32, true},
		{"non_dnssec_curve_rejects", bnv1.Curve_CURVE_SECP256K1, 32, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := ValidateMsgHashWidth(make([]byte, tc.hashLen), tc.curve)
			if tc.wantErr && err == nil {
				t.Fatalf("hashLen=%d curve=%v: expected error, got nil", tc.hashLen, tc.curve)
			}
			if !tc.wantErr && err != nil {
				t.Fatalf("hashLen=%d curve=%v: unexpected error: %v", tc.hashLen, tc.curve, err)
			}
		})
	}
}
