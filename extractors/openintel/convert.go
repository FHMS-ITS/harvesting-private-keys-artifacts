package openintel

import (
	"crypto/elliptic"
	"encoding/base64"
	"fmt"
	"strconv"

	bnv1 "bn/schemas/gen/go/biased_nonces/v1"

	"github.com/zmap/dns"
)

const dnssecSourceName = "dnssec"

func ConvertSigResult(sr dns.SigResult) (sigEntry, error) {
	switch sr.Algo {
	case dns.ECDSAP256SHA256, dns.ECDSAP384SHA384:
		return convertECDSA(sr)
	case dns.ED25519, dns.ED448:
		return convertEdDSA(sr)
	default:
		return sigEntry{}, fmt.Errorf("ConvertSigResult: unsupported DNSSEC algorithm %d", sr.Algo)
	}
}

func convertECDSA(sr dns.SigResult) (sigEntry, error) {
	curveEnum, err := CurveToProto(sr.Curve)
	if err != nil {
		return sigEntry{}, fmt.Errorf("ConvertSigResult: %w", err)
	}
	curve, byteLen, algoNumber, err := curveParams(curveEnum)
	if err != nil {
		return sigEntry{}, fmt.Errorf("ConvertSigResult: %w", err)
	}

	rawKey, err := base64.StdEncoding.DecodeString(sr.PublicKey)
	if err != nil {
		return sigEntry{}, fmt.Errorf("ConvertSigResult: decode PublicKey: %w", err)
	}

	compressed, err := CompressPublicKey(rawKey, curve)
	if err != nil {
		return sigEntry{}, fmt.Errorf("ConvertSigResult: %w", err)
	}

	if err := ValidateMsgHashWidth(sr.Hash, curveEnum); err != nil {
		return sigEntry{}, fmt.Errorf("ConvertSigResult: %w", err)
	}
	if len(sr.R) != byteLen {
		return sigEntry{}, fmt.Errorf("ConvertSigResult: r length = %d, want %d for %v", len(sr.R), byteLen, curveEnum)
	}
	if len(sr.S) != byteLen {
		return sigEntry{}, fmt.Errorf("ConvertSigResult: s length = %d, want %d for %v", len(sr.S), byteLen, curveEnum)
	}

	return sigEntry{
		pubkey: compressed,
		curve:  curveEnum,
		algo:   bnv1.Algo_ALGO_ECDSA,
		source: dnssecSourceName,
		pubkeyMetadata: map[string]string{
			"zone":      sr.Name,
			"flags":     strconv.FormatUint(uint64(sr.KeyType), 10),
			"algorithm": strconv.Itoa(algoNumber),
		},
		signature: &bnv1.Signature{
			MsgHash: sr.Hash,
			R:       sr.R,
			S:       sr.S,
		},
	}, nil
}

func curveParams(c bnv1.Curve) (elliptic.Curve, int, int, error) {
	switch c {
	case bnv1.Curve_CURVE_SECP256R1:
		return elliptic.P256(), 32, 13, nil
	case bnv1.Curve_CURVE_SECP384R1:
		return elliptic.P384(), 48, 14, nil
	default:
		return nil, 0, 0, fmt.Errorf("curveParams: %v is not a DNSSEC-supported curve", c)
	}
}

func convertEdDSA(sr dns.SigResult) (sigEntry, error) {
	curveEnum, width, algoNumber, err := eddsaCurveParams(sr.Algo)
	if err != nil {
		return sigEntry{}, fmt.Errorf("ConvertSigResult: %w", err)
	}

	aEnc, err := base64.StdEncoding.DecodeString(sr.PublicKey)
	if err != nil {
		return sigEntry{}, fmt.Errorf("ConvertSigResult: decode PublicKey: %w", err)
	}
	if len(aEnc) != width {
		return sigEntry{}, fmt.Errorf("ConvertSigResult: A_enc length = %d, want %d for %v", len(aEnc), width, curveEnum)
	}
	if len(sr.Hash) != width {
		return sigEntry{}, fmt.Errorf("ConvertSigResult: msg_hash (e) length = %d, want %d for %v", len(sr.Hash), width, curveEnum)
	}
	if len(sr.R) != width {
		return sigEntry{}, fmt.Errorf("ConvertSigResult: r (R_enc) length = %d, want %d for %v", len(sr.R), width, curveEnum)
	}
	if len(sr.S) != width {
		return sigEntry{}, fmt.Errorf("ConvertSigResult: s length = %d, want %d for %v", len(sr.S), width, curveEnum)
	}
	if len(sr.NonceHash) != width {
		return sigEntry{}, fmt.Errorf("ConvertSigResult: eddsa_nonce_hash length = %d, want %d for %v", len(sr.NonceHash), width, curveEnum)
	}

	return sigEntry{
		pubkey: aEnc,
		curve:  curveEnum,
		algo:   bnv1.Algo_ALGO_EDDSA,
		source: dnssecSourceName,
		pubkeyMetadata: map[string]string{
			"zone":      sr.Name,
			"flags":     strconv.FormatUint(uint64(sr.KeyType), 10),
			"algorithm": strconv.Itoa(algoNumber),
		},
		signature: &bnv1.Signature{
			MsgHash:        sr.Hash,
			R:              sr.R,
			S:              sr.S,
			EddsaNonceHash: sr.NonceHash,
		},
	}, nil
}

func eddsaCurveParams(alg uint8) (bnv1.Curve, int, int, error) {
	switch alg {
	case dns.ED25519:
		return bnv1.Curve_CURVE_EDWARDS25519, 32, 15, nil
	case dns.ED448:
		return bnv1.Curve_CURVE_EDWARDS448, 57, 16, nil
	default:
		return bnv1.Curve_CURVE_UNSPECIFIED, 0, 0, fmt.Errorf("eddsaCurveParams: alg %d is not an EdDSA algorithm", alg)
	}
}
