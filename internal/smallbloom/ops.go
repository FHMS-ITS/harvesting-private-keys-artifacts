package smallbloom

import (
	"fmt"

	"bn/internal/curve"
	v1 "bn/schemas/gen/go/biased_nonces/v1"
)

type Confirmer interface {
	Resolve(r []byte) (k uint64, found bool, err error)
}

type curveOps interface {
	walkSegment(start, end uint64, fn func(r []byte) error) error
	newConfirmer(maxBits int) (Confirmer, error)
	generatorDigest() [32]byte
}

func opsFor(crv int16) (curveOps, error) {
	switch crv {
	case int16(v1.Curve_CURVE_SECP256K1):
		return secp256k1Ops{}, nil
	case int16(v1.Curve_CURVE_SECP256R1):
		return weierstrassOps{c: curve.Secp256r1}, nil
	case int16(v1.Curve_CURVE_SECP384R1):
		return weierstrassOps{c: curve.Secp384r1}, nil
	case int16(v1.Curve_CURVE_SECP521R1):
		return weierstrassOps{c: curve.Secp521r1}, nil
	case int16(v1.Curve_CURVE_EDWARDS25519):
		return ed25519Ops{}, nil
	case int16(v1.Curve_CURVE_EDWARDS448):
		return ed448Ops{}, nil
	default:
		return nil, fmt.Errorf("smallbloom: curve %d is not supported by the Bloom path", crv)
	}
}

func NewConfirmer(curve int16, maxBits int) (Confirmer, error) {
	ops, err := opsFor(curve)
	if err != nil {
		return nil, err
	}
	return ops.newConfirmer(maxBits)
}

func SupportsCurve(curve int16) bool {
	_, err := opsFor(curve)
	return err == nil
}

type SupportedCurve struct {
	Curve int16
	Name  string
}

func SupportedCurves() []SupportedCurve {
	return []SupportedCurve{
		{int16(v1.Curve_CURVE_SECP256K1), "secp256k1"},
		{int16(v1.Curve_CURVE_SECP256R1), "secp256r1"},
		{int16(v1.Curve_CURVE_SECP384R1), "secp384r1"},
		{int16(v1.Curve_CURVE_SECP521R1), "secp521r1"},
		{int16(v1.Curve_CURVE_EDWARDS25519), "ed25519"},
		{int16(v1.Curve_CURVE_EDWARDS448), "ed448"},
	}
}
