package main

import (
	"testing"

	"bn/internal/params"
	v1 "bn/schemas/gen/go/biased_nonces/v1"
)

func TestCanonicalNamesMatchEstimatorVocabulary(t *testing.T) {
	for code := int16(1); code <= 7; code++ {
		curve := v1.Curve(code)
		cn, an, err := canonicalNames(curve, v1.Algo_ALGO_ECDSA)
		if err != nil {
			t.Fatalf("curve %v: %v", curve, err)
		}
		if _, ok := params.CurveCode[cn]; !ok {
			t.Errorf("curve %v -> %q is not a params.CurveCode key (estimator would reject it)", curve, cn)
		}
		if an != "ECDSA" {
			t.Errorf("algo ECDSA -> %q, want ECDSA", an)
		}
	}
	cn, an, err := canonicalNames(v1.Curve_CURVE_SECP256K1, v1.Algo_ALGO_SCHNORR)
	if err != nil {
		t.Fatal(err)
	}
	if cn != "SECP256K1" || an != "SCHNORR" {
		t.Errorf("got (%q,%q), want (SECP256K1, SCHNORR)", cn, an)
	}
}
