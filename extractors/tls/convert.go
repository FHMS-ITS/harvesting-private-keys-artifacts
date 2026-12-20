package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"fmt"
	"strconv"

	bnv1 "bn/schemas/gen/go/biased_nonces/v1"
	"producer"
)

const tlsSourceName = "tls"

var knownHashWidths = map[int]bool{20: true, 28: true, 32: true, 48: true, 64: true}

type tlsRecord struct {
	curveName  string
	pubkey     []byte
	digest     []byte
	derSig     []byte
	ip         string
	domain     string
	timestamp  int64
	tlsVersion string
}

func convertRecord(rec tlsRecord) (producer.SigEntry, error) {
	ci, err := curveFromTLSName(rec.curveName)
	if err != nil {
		return producer.SigEntry{}, fmt.Errorf("convertRecord: %w", err)
	}
	if !knownHashWidths[len(rec.digest)] {
		return producer.SigEntry{}, fmt.Errorf("convertRecord: digest length %d is not a known ECDSA hash width "+
			"(20/28/32/48/64) — the input may carry a pre-hash message instead of a digest", len(rec.digest))
	}

	compressed, err := CompressUncompressedPoint(rec.pubkey, ci)
	if err != nil {
		return producer.SigEntry{}, fmt.Errorf("convertRecord: %w", err)
	}
	x, y := elliptic.Unmarshal(ci.curve, rec.pubkey) //nolint:staticcheck
	pub := &ecdsa.PublicKey{Curve: ci.curve, X: x, Y: y}

	r, s, err := producer.DecodeECDSASig(rec.derSig, ci.curve.Params().N)
	if err != nil {
		return producer.SigEntry{}, fmt.Errorf("convertRecord: %w", err)
	}
	if !ecdsa.VerifyASN1(pub, rec.digest, rec.derSig) {
		return producer.SigEntry{}, fmt.Errorf("convertRecord: signature does not verify for %s key on %s",
			rec.curveName, rec.domain)
	}

	rBytes := make([]byte, ci.fieldBytes)
	sBytes := make([]byte, ci.fieldBytes)
	r.FillBytes(rBytes)
	s.FillBytes(sBytes)

	meta := map[string]string{
		"domain":      rec.domain,
		"ip":          rec.ip,
		"tls_version": rec.tlsVersion,
	}
	if rec.timestamp != 0 {
		meta["ts"] = strconv.FormatInt(rec.timestamp, 10)
	}

	return producer.SigEntry{
		Pubkey:         compressed,
		Curve:          ci.proto,
		Algo:           bnv1.Algo_ALGO_ECDSA,
		Source:         tlsSourceName,
		PubkeyMetadata: nil,
		Signature: &bnv1.Signature{
			MsgHash:  producer.BitsToInt(rec.digest, ci.qlenBits),
			R:        rBytes,
			S:        sBytes,
			Metadata: meta,
		},
	}, nil
}
