package openintel

import (
	"crypto/elliptic"
	"fmt"
	"math/big"

	bnv1 "bn/schemas/gen/go/biased_nonces/v1"
)

func CompressPublicKey(raw []byte, curve elliptic.Curve) ([]byte, error) {
	byteLen := (curve.Params().BitSize + 7) / 8
	if len(raw) != 2*byteLen {
		return nil, fmt.Errorf("CompressPublicKey: raw key length = %d, want %d for %s",
			len(raw), 2*byteLen, curve.Params().Name)
	}
	x := new(big.Int).SetBytes(raw[:byteLen])
	y := new(big.Int).SetBytes(raw[byteLen:])
	if !curve.IsOnCurve(x, y) {
		return nil, fmt.Errorf("CompressPublicKey: point not on %s", curve.Params().Name)
	}

	out := make([]byte, 1+byteLen)
	if y.Bit(0) == 0 {
		out[0] = 0x02
	} else {
		out[0] = 0x03
	}
	copy(out[1:], raw[:byteLen])
	return out, nil
}

func CurveToProto(name string) (bnv1.Curve, error) {
	switch name {
	case "P-256":
		return bnv1.Curve_CURVE_SECP256R1, nil
	case "P-384":
		return bnv1.Curve_CURVE_SECP384R1, nil
	default:
		return bnv1.Curve_CURVE_UNSPECIFIED, fmt.Errorf("CurveToProto: unsupported curve %q (RFC 6605 supports P-256 and P-384 only)", name)
	}
}
