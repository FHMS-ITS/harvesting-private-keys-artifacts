package smallnonce

import (
	"fmt"
	"math/big"

	"bn/internal/curve"
	"bn/internal/eddsa"
	"bn/internal/pgstore"
	"bn/internal/recover"
	v1 "bn/schemas/gen/go/biased_nonces/v1"
)

func PubkeyProbeKey(curveCode int, algo v1.Algo, pubkey []byte) ([]byte, error) {
	if ec, ok := eddsa.FromInt(curveCode); ok {
		if n := ec.EncodingLen(); len(pubkey) != n {
			return nil, fmt.Errorf("eddsa pubkey len %d, want %d (curve %d)", len(pubkey), n, curveCode)
		}
		return pubkey, nil
	}
	wc, ok := curve.FromInt(curveCode)
	if !ok {
		return nil, fmt.Errorf("unrecognised curve %d", curveCode)
	}
	fw := wc.FieldBytes()
	switch algo {
	case v1.Algo_ALGO_ECDSA:
		if len(pubkey) != fw+1 {
			return nil, fmt.Errorf("ecdsa pubkey len %d, want %d (SEC1-compressed, curve %d)", len(pubkey), fw+1, curveCode)
		}
		if pubkey[0] != 0x02 && pubkey[0] != 0x03 {
			return nil, fmt.Errorf("ecdsa pubkey not SEC1-compressed: prefix 0x%02x (curve %d)", pubkey[0], curveCode)
		}
		return pubkey[1:], nil
	case v1.Algo_ALGO_SCHNORR:
		if len(pubkey) != fw {
			return nil, fmt.Errorf("schnorr pubkey len %d, want %d (curve %d)", len(pubkey), fw, curveCode)
		}
		return pubkey, nil
	default:
		return nil, fmt.Errorf("unsupported algo %d for weierstrass curve %d", algo, curveCode)
	}
}

func RecoverFromScalar(curveCode int, algo v1.Algo, pubkey []byte, k uint64) ([]byte, bool, error) {
	kb := new(big.Int).SetUint64(k)
	if ec, ok := eddsa.FromInt(curveCode); ok {
		return recover.KeyFromScalarEdDSA(ec, pubkey, kb)
	}
	wc, ok := curve.FromInt(curveCode)
	if !ok {
		return nil, false, fmt.Errorf("smallprivatekey: unknown curve %d", curveCode)
	}
	switch algo {
	case v1.Algo_ALGO_ECDSA:
		return recover.KeyFromScalarECDSA(wc, pubkey, kb)
	case v1.Algo_ALGO_SCHNORR:
		return recover.KeyFromScalarSchnorr(wc, pubkey, kb)
	default:
		return nil, false, fmt.Errorf("smallprivatekey: unsupported algo %d", algo)
	}
}

func PubkeyProbeKeyFunc() pgstore.PubkeyProbeKeyFunc {
	return func(c v1.Curve, algo v1.Algo, pubkey []byte) ([]byte, error) {
		return PubkeyProbeKey(int(c), algo, pubkey)
	}
}

func SmallPrivatekeyRecoverFunc() pgstore.SmallPrivatekeyRecoverFunc {
	return func(c v1.Curve, algo v1.Algo, pubkey []byte, k uint64) ([]byte, bool, error) {
		return RecoverFromScalar(int(c), algo, pubkey, k)
	}
}
