package trivialcheck

import (
	"fmt"
	"math/big"

	"bn/internal/curve"
	"bn/internal/eddsa"
	"bn/internal/recover"
	v1 "bn/schemas/gen/go/biased_nonces/v1"
)

type Engine interface {
	KEqualsDTarget(pubkey []byte) (*big.Int, error)
	KEqualsD(pubkey []byte, sig recover.Sig) ([]byte, bool, error)
	DupNonce(pubkey []byte, a, b recover.Sig) ([]byte, bool, error)
	HEqualsD(pubkey []byte, s *v1.Signature) ([]byte, bool, error)
	KEqualsQxTarget(pubkey []byte) (*big.Int, error)
	KEqualsQyTarget(pubkey []byte) (*big.Int, error)
	KEqualsQx(pubkey []byte, sig recover.Sig) ([]byte, bool, error)
	KEqualsQy(pubkey []byte, sig recover.Sig) ([]byte, bool, error)
	FilterMatch(scratch *big.Int, sigR []byte, target *big.Int) bool
}

type weierstrassEngine struct {
	c          curve.Curve
	algo       v1.Algo
	normalized bool
}

func (e weierstrassEngine) KEqualsDTarget(pubkey []byte) (*big.Int, error) {
	return kEqualsDTargetByAlgo(e.c, e.algo, pubkey)
}

func (e weierstrassEngine) KEqualsD(pubkey []byte, sig recover.Sig) ([]byte, bool, error) {
	return recoverKEqualsDByAlgo(e.c, e.algo, pubkey, sig, e.normalized)
}

func (e weierstrassEngine) DupNonce(pubkey []byte, a, b recover.Sig) ([]byte, bool, error) {
	return recoverDupNonceByAlgo(e.c, e.algo, pubkey, a, b, e.normalized)
}

func (e weierstrassEngine) HEqualsD(pubkey []byte, s *v1.Signature) ([]byte, bool, error) {
	return recoverHEqualsDByAlgo(e.c, e.algo, pubkey, recover.Sig{
		R:       new(big.Int).SetBytes(s.R),
		S:       new(big.Int).SetBytes(s.S),
		MsgHash: new(big.Int).SetBytes(s.MsgHash),
	}, e.normalized)
}

func (e weierstrassEngine) KEqualsQxTarget(pubkey []byte) (*big.Int, error) {
	return kEqualsQxTargetByAlgo(e.c, e.algo, pubkey)
}

func (e weierstrassEngine) KEqualsQyTarget(pubkey []byte) (*big.Int, error) {
	return kEqualsQyTargetByAlgo(e.c, e.algo, pubkey)
}

func (e weierstrassEngine) KEqualsQx(pubkey []byte, sig recover.Sig) ([]byte, bool, error) {
	return recoverKEqualsQxByAlgo(e.c, e.algo, pubkey, sig, e.normalized)
}

func (e weierstrassEngine) KEqualsQy(pubkey []byte, sig recover.Sig) ([]byte, bool, error) {
	return recoverKEqualsQyByAlgo(e.c, e.algo, pubkey, sig, e.normalized)
}

func (e weierstrassEngine) FilterMatch(scratch *big.Int, sigR []byte, target *big.Int) bool {
	return scratch.SetBytes(sigR).Cmp(target) == 0
}

type eddsaEngine struct{ c eddsa.Curve }

func (e eddsaEngine) KEqualsDTarget(pubkey []byte) (*big.Int, error) {
	return recover.KEqualsDTargetEdDSA(pubkey), nil
}

func (e eddsaEngine) KEqualsD(pubkey []byte, sig recover.Sig) ([]byte, bool, error) {
	return recover.RecoverKEqualsDEdDSA(e.c, pubkey, sig)
}

func (e eddsaEngine) DupNonce(pubkey []byte, a, b recover.Sig) ([]byte, bool, error) {
	return recover.RecoverDupNonceEdDSA(e.c, pubkey, a, b)
}

func (e eddsaEngine) HEqualsD(pubkey []byte, s *v1.Signature) ([]byte, bool, error) {
	if len(s.EddsaNonceHash) == 0 {
		return nil, false, fmt.Errorf("eddsa signature missing eddsa_nonce_hash for k==h")
	}
	return recover.RecoverHEqualsDEdDSA(e.c, pubkey, recover.Sig{
		R:       new(big.Int).SetBytes(s.R),
		S:       new(big.Int).SetBytes(s.S),
		MsgHash: new(big.Int).SetBytes(s.MsgHash),
	}, new(big.Int).SetBytes(s.EddsaNonceHash))
}

func (e eddsaEngine) KEqualsQxTarget(pubkey []byte) (*big.Int, error) {
	return recover.KEqualsQxTargetEdDSA(e.c, pubkey)
}

func (e eddsaEngine) KEqualsQyTarget(pubkey []byte) (*big.Int, error) {
	return recover.KEqualsQyTargetEdDSA(e.c, pubkey)
}

func (e eddsaEngine) KEqualsQx(pubkey []byte, sig recover.Sig) ([]byte, bool, error) {
	return recover.RecoverKEqualsQxEdDSA(e.c, pubkey, sig)
}

func (e eddsaEngine) KEqualsQy(pubkey []byte, sig recover.Sig) ([]byte, bool, error) {
	return recover.RecoverKEqualsQyEdDSA(e.c, pubkey, sig)
}

func (e eddsaEngine) FilterMatch(scratch *big.Int, sigR []byte, target *big.Int) bool {
	scratch.SetBytes(sigR)
	scratch.SetBit(scratch, 7, 0)
	return scratch.Cmp(target) == 0
}

func EngineFor(c v1.Curve, algo v1.Algo, normalized bool) (Engine, bool) {
	if ec, ok := eddsa.FromInt(int(c)); ok {
		return eddsaEngine{c: ec}, true
	}
	if wc, ok := curve.FromInt(int(c)); ok {
		return weierstrassEngine{c: wc, algo: algo, normalized: normalized}, true
	}
	return nil, false
}

func IsEdwards(c v1.Curve) (bool, error) {
	if _, ok := eddsa.FromInt(int(c)); ok {
		return true, nil
	}
	if _, ok := curve.FromInt(int(c)); ok {
		return false, nil
	}
	return false, fmt.Errorf("trivialcheck: unrecognised curve %d", c)
}

func ProbeKeyInto(dst *big.Int, c v1.Curve, r []byte) (*big.Int, error) {
	dst.SetBytes(r)
	if _, ok := eddsa.FromInt(int(c)); ok {
		dst.SetBit(dst, 7, 0)
		return dst, nil
	}
	if _, ok := curve.FromInt(int(c)); ok {
		return dst, nil
	}
	return nil, fmt.Errorf("trivialcheck probe key: unrecognised curve %d", c)
}

func recoverKEqualsDByAlgo(c curve.Curve, algo v1.Algo, pubkey []byte, sig recover.Sig, normalized bool) ([]byte, bool, error) {
	switch algo {
	case v1.Algo_ALGO_ECDSA:
		return recover.RecoverKEqualsD(c, pubkey, sig)
	case v1.Algo_ALGO_SCHNORR:
		return recover.RecoverKEqualsDSchnorr(c, pubkey, sig, normalized)
	default:
		return nil, false, fmt.Errorf("unsupported algo %d for recovery", algo)
	}
}

func kEqualsDTargetByAlgo(c curve.Curve, algo v1.Algo, pubkey []byte) (*big.Int, error) {
	switch algo {
	case v1.Algo_ALGO_ECDSA:
		return recover.KEqualsDTarget(c, pubkey)
	case v1.Algo_ALGO_SCHNORR:
		return recover.KEqualsDTargetSchnorr(pubkey), nil
	default:
		return nil, fmt.Errorf("unsupported algo %d for recovery", algo)
	}
}

func kEqualsQxTargetByAlgo(c curve.Curve, algo v1.Algo, pubkey []byte) (*big.Int, error) {
	switch algo {
	case v1.Algo_ALGO_ECDSA:
		return recover.KEqualsQxTarget(c, pubkey)
	case v1.Algo_ALGO_SCHNORR:
		return recover.KEqualsQxTargetSchnorr(c, pubkey), nil
	default:
		return nil, fmt.Errorf("unsupported algo %d for recovery", algo)
	}
}

func kEqualsQyTargetByAlgo(c curve.Curve, algo v1.Algo, pubkey []byte) (*big.Int, error) {
	switch algo {
	case v1.Algo_ALGO_ECDSA:
		return recover.KEqualsQyTarget(c, pubkey)
	case v1.Algo_ALGO_SCHNORR:
		return recover.KEqualsQyTargetSchnorr(c, pubkey)
	default:
		return nil, fmt.Errorf("unsupported algo %d for recovery", algo)
	}
}

func recoverKEqualsQxByAlgo(c curve.Curve, algo v1.Algo, pubkey []byte, sig recover.Sig, normalized bool) ([]byte, bool, error) {
	switch algo {
	case v1.Algo_ALGO_ECDSA:
		return recover.RecoverKEqualsQx(c, pubkey, sig)
	case v1.Algo_ALGO_SCHNORR:
		return recover.RecoverKEqualsQxSchnorr(c, pubkey, sig, normalized)
	default:
		return nil, false, fmt.Errorf("unsupported algo %d for recovery", algo)
	}
}

func recoverKEqualsQyByAlgo(c curve.Curve, algo v1.Algo, pubkey []byte, sig recover.Sig, normalized bool) ([]byte, bool, error) {
	switch algo {
	case v1.Algo_ALGO_ECDSA:
		return recover.RecoverKEqualsQy(c, pubkey, sig)
	case v1.Algo_ALGO_SCHNORR:
		return recover.RecoverKEqualsQySchnorr(c, pubkey, sig, normalized)
	default:
		return nil, false, fmt.Errorf("unsupported algo %d for recovery", algo)
	}
}

func recoverDupNonceByAlgo(c curve.Curve, algo v1.Algo, pubkey []byte, a, b recover.Sig, normalized bool) ([]byte, bool, error) {
	switch algo {
	case v1.Algo_ALGO_ECDSA:
		return recover.RecoverDupNonce(c, pubkey, a, b, normalized)
	case v1.Algo_ALGO_SCHNORR:
		return recover.RecoverDupNonceSchnorr(c, pubkey, a, b, normalized)
	default:
		return nil, false, fmt.Errorf("unsupported algo %d for recovery", algo)
	}
}

func recoverHEqualsDByAlgo(c curve.Curve, algo v1.Algo, pubkey []byte, sig recover.Sig, normalized bool) ([]byte, bool, error) {
	switch algo {
	case v1.Algo_ALGO_ECDSA:
		return recover.RecoverHEqualsD(c, pubkey, sig)
	case v1.Algo_ALGO_SCHNORR:
		return recover.RecoverHEqualsDSchnorr(c, pubkey, sig, normalized)
	default:
		return nil, false, fmt.Errorf("unsupported algo %d for recovery", algo)
	}
}
