package main

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"fmt"

	bnv1 "bn/schemas/gen/go/biased_nonces/v1"

	_ "crypto/sha256"
	_ "crypto/sha512"
)

type curveInfo struct {
	proto      bnv1.Curve
	curve      elliptic.Curve
	fieldBytes int
	qlenBits   int
	hash       crypto.Hash
}

func curveFromECKey(pub *ecdsa.PublicKey) (curveInfo, error) {
	var ci curveInfo
	switch pub.Curve {
	case elliptic.P256():
		ci.proto, ci.curve, ci.hash = bnv1.Curve_CURVE_SECP256R1, elliptic.P256(), crypto.SHA256
	case elliptic.P384():
		ci.proto, ci.curve, ci.hash = bnv1.Curve_CURVE_SECP384R1, elliptic.P384(), crypto.SHA384
	case elliptic.P521():
		ci.proto, ci.curve, ci.hash = bnv1.Curve_CURVE_SECP521R1, elliptic.P521(), crypto.SHA512
	default:
		name := "nil"
		if pub.Curve != nil {
			name = pub.Curve.Params().Name
		}
		return curveInfo{}, fmt.Errorf("curveFromECKey: unsupported curve %q (supported: P-256, P-384, P-521)", name)
	}
	ci.fieldBytes = (ci.curve.Params().BitSize + 7) / 8
	ci.qlenBits = ci.curve.Params().N.BitLen()
	return ci, nil
}
