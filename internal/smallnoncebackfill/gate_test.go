package smallnoncebackfill_test

import (
	"testing"

	"bn/internal/smallnoncebackfill"
	v1 "bn/schemas/gen/go/biased_nonces/v1"
)

func TestMissingCoverage(t *testing.T) {
	const (
		secp256k1 = int16(v1.Curve_CURVE_SECP256K1)
		ed25519   = int16(v1.Curve_CURVE_EDWARDS25519)
		brainpool = int16(v1.Curve_CURVE_BRAINPOOLP256R1)
	)
	tests := []struct {
		name    string
		present []int16
		loaded  map[int16]bool
		want    []int16
	}{
		{
			name:    "capable present curve with no filter is flagged",
			present: []int16{secp256k1, ed25519},
			loaded:  map[int16]bool{secp256k1: true},
			want:    []int16{ed25519},
		},
		{
			name:    "all capable present curves loaded ⇒ nothing missing",
			present: []int16{secp256k1, ed25519},
			loaded:  map[int16]bool{secp256k1: true, ed25519: true},
			want:    nil,
		},
		{
			name:    "a present non-capable curve is never flagged even with no filter",
			present: []int16{secp256k1, brainpool},
			loaded:  map[int16]bool{secp256k1: true},
			want:    nil,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := smallnoncebackfill.MissingCoverage(tc.present, tc.loaded)
			if !eqInt16(got, tc.want) {
				t.Errorf("MissingCoverage(%v, %v) = %v, want %v", tc.present, tc.loaded, got, tc.want)
			}
		})
	}
}

func eqInt16(a, b []int16) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}
