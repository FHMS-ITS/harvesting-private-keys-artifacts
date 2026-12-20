package validate

import (
	"bytes"
	"encoding/hex"
	"fmt"
	"math/big"

	"bn/internal/curve"
	"bn/internal/eddsa"
	v1 "bn/schemas/gen/go/biased_nonces/v1"
)

const maxEddsaMessageLen = 1 << 22

func Full(b *v1.Bundle, sourceKnown bool) error {
	pubLen, fw, err := resolveWidths(b.Algo, b.Curve)
	if err != nil {
		return err
	}
	if isSentinelSource(b.Source) {
		return fmt.Errorf("source %q is a reserved sentinel — extractors must not submit @-prefix sources", b.Source)
	}
	if !sourceKnown {
		return fmt.Errorf("source %q is not registered", b.Source)
	}
	if len(b.Signatures) == 0 {
		return fmt.Errorf("bundle has no signatures")
	}
	if len(b.Pubkey) != pubLen {
		return fmt.Errorf("pubkey length %d, want %d", len(b.Pubkey), pubLen)
	}
	isEdDSA := b.Algo == v1.Algo_ALGO_EDDSA
	var ec eddsa.Curve
	if isEdDSA {
		var ok bool
		if ec, ok = eddsa.FromInt(int(b.Curve)); !ok {
			return fmt.Errorf("EdDSA curve %d not resolvable", b.Curve)
		}
	}
	for i, sig := range b.Signatures {
		if len(sig.MsgHash) != fw || len(sig.R) != fw || len(sig.S) != fw {
			return fmt.Errorf("signature %d: msg_hash/r/s must each be %d bytes (got %d/%d/%d)",
				i, fw, len(sig.MsgHash), len(sig.R), len(sig.S))
		}
		if isEdDSA {
			if len(sig.EddsaNonceHash) != fw {
				return fmt.Errorf("signature %d: EdDSA eddsa_nonce_hash must be %d bytes (got %d)",
					i, fw, len(sig.EddsaNonceHash))
			}
		} else if len(sig.EddsaNonceHash) != 0 {
			return fmt.Errorf("signature %d: eddsa_nonce_hash must be empty for algo %d (got %d bytes)",
				i, b.Algo, len(sig.EddsaNonceHash))
		}
		if err := checkEddsaMessage(i, isEdDSA, ec, b.Pubkey, sig, true); err != nil {
			return err
		}
	}
	return nil
}

func checkEddsaMessage(i int, isEdDSA bool, ec eddsa.Curve, aEnc []byte, sig *v1.Signature, deep bool) error {
	mHex := sig.Metadata["m"]
	if !isEdDSA {
		if mHex != "" {
			return fmt.Errorf("signature %d: metadata[\"m\"] must be absent for a non-EdDSA signature", i)
		}
		return nil
	}
	if mHex == "" {
		return fmt.Errorf("signature %d: EdDSA requires metadata[\"m\"] (the hex signed message)", i)
	}
	if !deep {
		return nil
	}
	m, err := hex.DecodeString(mHex)
	if err != nil {
		return fmt.Errorf("signature %d: metadata[\"m\"] is not valid hex: %w", i, err)
	}
	if len(m) > maxEddsaMessageLen {
		return fmt.Errorf("signature %d: signed message M is %d bytes, over the %d-byte cap", i, len(m), maxEddsaMessageLen)
	}
	if e := ec.Challenge(sig.R, aEnc, m); e.Cmp(new(big.Int).SetBytes(sig.MsgHash)) != 0 {
		return fmt.Errorf("signature %d: msg_hash != challenge(R,A,M); metadata[\"m\"] does not bind the signature", i)
	}
	if dpn := ec.DroppedPrefixNonce(m); !bytes.Equal(sig.EddsaNonceHash, dpn) {
		return fmt.Errorf("signature %d: eddsa_nonce_hash != droppedPrefixNonce(M); metadata[\"m\"] does not bind the k==h candidate", i)
	}
	return nil
}

func Structural(b *v1.Bundle) error {
	if _, _, err := resolveWidths(b.Algo, b.Curve); err != nil {
		return err
	}
	if isSentinelSource(b.Source) {
		return fmt.Errorf("source %q is a reserved sentinel — must not appear on a queue payload", b.Source)
	}
	if len(b.Pubkey) == 0 {
		return fmt.Errorf("bundle has empty pubkey")
	}
	if len(b.Signatures) == 0 {
		return fmt.Errorf("bundle has no signatures")
	}
	isEdDSA := b.Algo == v1.Algo_ALGO_EDDSA
	for i, sig := range b.Signatures {
		if len(sig.MsgHash) == 0 || len(sig.R) == 0 || len(sig.S) == 0 {
			return fmt.Errorf("signature %d: msg_hash/r/s must be non-empty", i)
		}
		if isEdDSA && len(sig.EddsaNonceHash) == 0 {
			return fmt.Errorf("signature %d: EdDSA eddsa_nonce_hash must be non-empty", i)
		}
		if err := checkEddsaMessage(i, isEdDSA, 0, nil, sig, false); err != nil {
			return err
		}
	}
	return nil
}

func NonceWidth(algo v1.Algo, c v1.Curve) (int, error) {
	_, fieldWidth, err := resolveWidths(algo, c)
	return fieldWidth, err
}

func resolveWidths(algo v1.Algo, c v1.Curve) (pubLen, fieldWidth int, err error) {
	switch algo {
	case v1.Algo_ALGO_ECDSA, v1.Algo_ALGO_SCHNORR:
		wc, ok := curve.FromInt(int(c))
		if !ok {
			return 0, 0, fmt.Errorf("algo %d requires a Weierstrass curve, got curve %d", algo, c)
		}
		fw := wc.FieldBytes()
		pub := wc.SEC1Len()
		if algo == v1.Algo_ALGO_SCHNORR {
			pub = fw
		}
		return pub, fw, nil
	case v1.Algo_ALGO_EDDSA:
		ec, ok := eddsa.FromInt(int(c))
		if !ok {
			return 0, 0, fmt.Errorf("EdDSA requires an Edwards curve, got curve %d", c)
		}
		w := ec.EncodingLen()
		return w, w, nil
	default:
		return 0, 0, fmt.Errorf("unsupported or unspecified algo %d", algo)
	}
}

func isSentinelSource(source string) bool {
	return len(source) > 0 && source[0] == '@'
}
