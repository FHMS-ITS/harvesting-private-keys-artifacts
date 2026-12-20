package main

import (
	"bytes"
	"crypto/elliptic"
	"strconv"
	"testing"

	bnv1 "bn/schemas/gen/go/biased_nonces/v1"
)

func rawXY(curve elliptic.Curve) []byte {
	byteLen := (curve.Params().BitSize + 7) / 8
	out := make([]byte, 2*byteLen)
	x, y := curve.Params().Gx.Bytes(), curve.Params().Gy.Bytes()
	copy(out[byteLen-len(x):byteLen], x)
	copy(out[2*byteLen-len(y):], y)
	return out
}

func TestCompressPublicKey_Generator(t *testing.T) {
	for _, tc := range []struct {
		name      string
		curve     elliptic.Curve
		outLen    int
		xLen      int
		wantPrefx byte
	}{
		{"P-256", elliptic.P256(), 33, 32, 0x03},
		{"P-384", elliptic.P384(), 49, 48, 0x03},
	} {
		t.Run(tc.name, func(t *testing.T) {
			raw := rawXY(tc.curve)
			got, err := CompressPublicKey(raw, tc.curve)
			if err != nil {
				t.Fatalf("CompressPublicKey: %v", err)
			}
			if len(got) != tc.outLen {
				t.Fatalf("compressed length = %d, want %d", len(got), tc.outLen)
			}
			if got[0] != tc.wantPrefx {
				t.Errorf("prefix byte = %#x, want %#x", got[0], tc.wantPrefx)
			}
			wantX := tc.curve.Params().Gx.Bytes()
			wantXPadded := make([]byte, tc.xLen)
			copy(wantXPadded[tc.xLen-len(wantX):], wantX)
			if !bytes.Equal(got[1:], wantXPadded) {
				t.Errorf("X bytes = %x, want %x", got[1:], wantXPadded)
			}
		})
	}
}

func TestCompressPublicKey_WrongLength(t *testing.T) {
	curve := elliptic.P256()
	for _, n := range []int{0, 32, 63, 65, 96} {
		t.Run("len_"+strconv.Itoa(n), func(t *testing.T) {
			if _, err := CompressPublicKey(make([]byte, n), curve); err == nil {
				t.Fatalf("len=%d: expected error, got nil", n)
			}
		})
	}
}

func TestCompressPublicKey_OffCurve(t *testing.T) {
	curve := elliptic.P256()
	raw := make([]byte, 64)
	raw[31] = 0x01
	if _, err := CompressPublicKey(raw, curve); err == nil {
		t.Fatalf("expected off-curve rejection, got nil")
	}
}

func TestCurveToProto(t *testing.T) {
	for _, tc := range []struct {
		dnsName string
		want    bnv1.Curve
		wantErr bool
	}{
		{"P-256", bnv1.Curve_CURVE_SECP256R1, false},
		{"P-384", bnv1.Curve_CURVE_SECP384R1, false},
		{"P-521", bnv1.Curve_CURVE_UNSPECIFIED, true},
		{"", bnv1.Curve_CURVE_UNSPECIFIED, true},
		{"secp256k1", bnv1.Curve_CURVE_UNSPECIFIED, true},
	} {
		t.Run(tc.dnsName, func(t *testing.T) {
			got, err := CurveToProto(tc.dnsName)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("got %v, want error", got)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if got != tc.want {
				t.Fatalf("got %v, want %v", got, tc.want)
			}
		})
	}
}
