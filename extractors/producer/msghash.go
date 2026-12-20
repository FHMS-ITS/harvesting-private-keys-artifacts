package producer

import (
	"fmt"
	"math/big"

	bnv1 "bn/schemas/gen/go/biased_nonces/v1"
)

func BitsToInt(digest []byte, qlenBits int) []byte {
	z := new(big.Int).SetBytes(digest)
	if excess := len(digest)*8 - qlenBits; excess > 0 {
		z.Rsh(z, uint(excess))
	}
	out := make([]byte, (qlenBits+7)/8)
	z.FillBytes(out)
	return out
}

func ValidateMsgHashWidth(h []byte, curve bnv1.Curve) error {
	var want int
	switch curve {
	case bnv1.Curve_CURVE_SECP256R1:
		want = 32
	case bnv1.Curve_CURVE_SECP384R1:
		want = 48
	default:
		return fmt.Errorf("ValidateMsgHashWidth: curve %v is not a DNSSEC-supported curve", curve)
	}
	if len(h) != want {
		return fmt.Errorf("ValidateMsgHashWidth: msg_hash length = %d, want %d for %v", len(h), want, curve)
	}
	return nil
}
