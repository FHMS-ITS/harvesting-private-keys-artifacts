package openintel

import (
	"fmt"

	bnv1 "bn/schemas/gen/go/biased_nonces/v1"
)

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
