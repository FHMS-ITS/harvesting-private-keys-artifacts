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

func Recover(curveCode int, algo v1.Algo, pubkey []byte, k *big.Int, sig recover.Sig, normalized bool) ([]byte, bool, error) {
	if ec, ok := eddsa.FromInt(curveCode); ok {
		L := ec.Order()
		for _, kc := range []*big.Int{k, new(big.Int).Sub(L, k)} {
			priv, ok, err := recover.KeyFromKnownNonceEdDSA(ec, kc, sig, pubkey)
			if err != nil {
				return nil, false, err
			}
			if ok {
				return priv, true, nil
			}
		}
		return nil, false, nil
	}
	wc, ok := curve.FromInt(curveCode)
	if !ok {
		return nil, false, fmt.Errorf("smallnonce: unknown curve %d", curveCode)
	}
	switch algo {
	case v1.Algo_ALGO_ECDSA:
		return recover.KeyFromKnownNonce(wc, k, sig, pubkey)
	case v1.Algo_ALGO_SCHNORR:
		n := wc.Order()
		for _, kc := range []*big.Int{k, new(big.Int).Sub(n, k)} {
			priv, ok, err := recover.KeyFromKnownNonceSchnorr(wc, kc, pubkey, sig, normalized)
			if err != nil {
				return nil, false, err
			}
			if ok {
				return priv, true, nil
			}
		}
		return nil, false, nil
	default:
		return nil, false, fmt.Errorf("smallnonce: unsupported algo %d", algo)
	}
}

func RecoverFunc() pgstore.SmallNonceRecoverFunc {
	return func(c v1.Curve, algo v1.Algo, pubkey []byte, k int64, r, s, msgHash []byte, normalized bool) ([]byte, bool, error) {
		return Recover(int(c), algo, pubkey, big.NewInt(k), recover.Sig{
			R:       new(big.Int).SetBytes(r),
			S:       new(big.Int).SetBytes(s),
			MsgHash: new(big.Int).SetBytes(msgHash),
		}, normalized)
	}
}
