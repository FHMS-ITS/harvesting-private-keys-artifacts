package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/x509"
	"encoding/base64"
	"fmt"
	"strconv"

	bnv1 "bn/schemas/gen/go/biased_nonces/v1"

	"producer"
)

const pypiSourceName = "pypi"

const inTotoPayloadType = "application/vnd.in-toto+json"

type attestation struct {
	Envelope struct {
		Signature string `json:"signature"`
		Statement string `json:"statement"`
	} `json:"envelope"`
	VerificationMaterial struct {
		Certificate         string              `json:"certificate"`
		TransparencyEntries []transparencyEntry `json:"transparency_entries"`
	} `json:"verification_material"`
}

type transparencyEntry struct {
	LogIndex string `json:"logIndex"`
}

func extractAttestation(att attestation, artifact string, timestamp int64) (producer.SigEntry, bool, error) {
	if att.VerificationMaterial.Certificate == "" {
		return producer.SigEntry{}, false, fmt.Errorf("extractAttestation: %s: missing certificate", artifact)
	}
	certDER, err := base64.StdEncoding.DecodeString(att.VerificationMaterial.Certificate)
	if err != nil {
		return producer.SigEntry{}, false, fmt.Errorf("extractAttestation: %s: decode certificate: %w", artifact, err)
	}
	cert, err := x509.ParseCertificate(certDER)
	if err != nil {
		return producer.SigEntry{}, false, fmt.Errorf("extractAttestation: %s: parse certificate: %w", artifact, err)
	}
	pub, isECDSA := cert.PublicKey.(*ecdsa.PublicKey)
	if !isECDSA {
		return producer.SigEntry{}, false, nil
	}
	ci, err := curveFromECKey(pub)
	if err != nil {
		return producer.SigEntry{}, false, fmt.Errorf("extractAttestation: %s: %w", artifact, err)
	}

	statement, err := base64.StdEncoding.DecodeString(att.Envelope.Statement)
	if err != nil {
		return producer.SigEntry{}, false, fmt.Errorf("extractAttestation: %s: decode statement: %w", artifact, err)
	}
	derSig, err := base64.StdEncoding.DecodeString(att.Envelope.Signature)
	if err != nil {
		return producer.SigEntry{}, false, fmt.Errorf("extractAttestation: %s: decode signature: %w", artifact, err)
	}

	r, s, err := producer.DecodeECDSASig(derSig, ci.curve.Params().N)
	if err != nil {
		return producer.SigEntry{}, false, fmt.Errorf("extractAttestation: %s: %w", artifact, err)
	}

	h := ci.hash.New()
	h.Write(pae([]byte(inTotoPayloadType), statement))
	digest := h.Sum(nil)

	if !ecdsa.VerifyASN1(pub, digest, derSig) {
		return producer.SigEntry{}, false, fmt.Errorf("extractAttestation: %s: signature does not verify", artifact)
	}

	rBytes := make([]byte, ci.fieldBytes)
	sBytes := make([]byte, ci.fieldBytes)
	r.FillBytes(rBytes)
	s.FillBytes(sBytes)

	meta := map[string]string{"artifact": artifact}
	if timestamp != 0 {
		meta["ts"] = strconv.FormatInt(timestamp, 10)
	}
	if len(att.VerificationMaterial.TransparencyEntries) > 0 {
		if idx := att.VerificationMaterial.TransparencyEntries[0].LogIndex; idx != "" {
			meta["transparency_log_index"] = idx
		}
	}

	return producer.SigEntry{
		Pubkey: compressPublicKey(pub, ci.fieldBytes),
		Curve:  ci.proto,
		Algo:   bnv1.Algo_ALGO_ECDSA,
		Source: pypiSourceName,
		Signature: &bnv1.Signature{
			MsgHash:  producer.BitsToInt(digest, ci.qlenBits),
			R:        rBytes,
			S:        sBytes,
			Metadata: meta,
		},
	}, true, nil
}

func compressPublicKey(pub *ecdsa.PublicKey, fieldBytes int) []byte {
	out := make([]byte, 1+fieldBytes)
	if pub.Y.Bit(0) == 0 {
		out[0] = 0x02
	} else {
		out[0] = 0x03
	}
	pub.X.FillBytes(out[1:])
	return out
}

func pae(payloadType, payload []byte) []byte {
	var b bytes.Buffer
	b.WriteString("DSSEv1 ")
	b.WriteString(strconv.Itoa(len(payloadType)))
	b.WriteByte(' ')
	b.Write(payloadType)
	b.WriteByte(' ')
	b.WriteString(strconv.Itoa(len(payload)))
	b.WriteByte(' ')
	b.Write(payload)
	return b.Bytes()
}
