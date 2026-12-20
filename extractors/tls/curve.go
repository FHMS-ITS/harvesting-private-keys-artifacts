package main

import (
	"crypto/elliptic"
	"fmt"

	bnv1 "bn/schemas/gen/go/biased_nonces/v1"
)

type curveInfo struct {
	proto      bnv1.Curve
	curve      elliptic.Curve
	fieldBytes int
	qlenBits   int
}

func curveFromTLSName(name string) (curveInfo, error) {
	var ci curveInfo
	switch name {
	case "P-256":
		ci.proto, ci.curve = bnv1.Curve_CURVE_SECP256R1, elliptic.P256()
	case "P-384":
		ci.proto, ci.curve = bnv1.Curve_CURVE_SECP384R1, elliptic.P384()
	case "P-521":
		ci.proto, ci.curve = bnv1.Curve_CURVE_SECP521R1, elliptic.P521()
	default:
		return curveInfo{}, fmt.Errorf("curveFromTLSName: unsupported curve %q (TLS ECDSA supports P-256, P-384, P-521)", name)
	}
	ci.fieldBytes = (ci.curve.Params().BitSize + 7) / 8
	ci.qlenBits = ci.curve.Params().N.BitLen()
	return ci, nil
}
