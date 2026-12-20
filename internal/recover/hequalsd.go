package recover

import (
	"math/big"

	"bn/internal/curve"
	"bn/internal/eddsa"
)

func recoverKnownCandidateECDSA(c curve.Curve, pubkey []byte, sig Sig, candidate *big.Int) ([]byte, bool, error) {
	n := c.Order()
	cand := new(big.Int).Mod(candidate, n)
	if cand.Sign() == 0 {
		return nil, false, nil
	}
	r := c.ScalarMulGenerator(cand)
	if r.Infinity || new(big.Int).Mod(r.X, n).Cmp(sig.R) != 0 {
		return nil, false, nil
	}
	return KeyFromKnownNonce(c, cand, sig, pubkey)
}

func RecoverHEqualsD(c curve.Curve, pubkey []byte, sig Sig) ([]byte, bool, error) {
	return recoverKnownCandidateECDSA(c, pubkey, sig, sig.MsgHash)
}

func recoverKnownCandidateSchnorr(c curve.Curve, pubkeyX []byte, sig Sig, candidate *big.Int, normalized bool) ([]byte, bool, error) {
	n := c.Order()
	cand := new(big.Int).Mod(candidate, n)
	if cand.Sign() == 0 {
		return nil, false, nil
	}
	rPoint := c.ScalarMulGenerator(cand)
	if rPoint.Infinity || rPoint.X.Cmp(sig.R) != 0 {
		return nil, false, nil
	}
	pX := new(big.Int).SetBytes(pubkeyX)
	e := c.Bip340Challenge(sig.R, pX, sig.MsgHash)
	eInv := new(big.Int).ModInverse(e, n)
	if eInv == nil {
		return nil, false, nil
	}
	for _, k := range []*big.Int{cand, new(big.Int).Sub(n, cand)} {
		base := new(big.Int).Sub(sig.S, k)
		base.Mul(base, eInv)
		base.Mod(base, n)
		for _, d := range dCanonVariants(n, base, normalized) {
			if d.Sign() == 0 {
				continue
			}
			if verifySchnorr(c, d, pX) {
				out := make([]byte, c.FieldBytes())
				d.FillBytes(out)
				return out, true, nil
			}
		}
	}
	return nil, false, nil
}

func RecoverHEqualsDSchnorr(c curve.Curve, pubkeyX []byte, sig Sig, normalized bool) ([]byte, bool, error) {
	return recoverKnownCandidateSchnorr(c, pubkeyX, sig, sig.MsgHash, normalized)
}

func RecoverHEqualsDEdDSA(c eddsa.Curve, pubkeyEnc []byte, sig Sig, candidate *big.Int) ([]byte, bool, error) {
	n := c.Order()
	cand := new(big.Int).Mod(candidate, n)
	if cand.Sign() == 0 {
		return nil, false, nil
	}
	target := c.ScalarMulBaseEncoded(cand)
	rEnc := make([]byte, c.EncodingLen())
	sig.R.FillBytes(rEnc)
	if !maskedYEqual(rEnc, target) {
		return nil, false, nil
	}
	eInv := new(big.Int).ModInverse(sig.MsgHash, n)
	if eInv == nil {
		return nil, false, nil
	}
	for _, k := range []*big.Int{cand, new(big.Int).Sub(n, cand)} {
		a := new(big.Int).Sub(sig.S, k)
		a.Mul(a, eInv)
		a.Mod(a, n)
		if a.Sign() == 0 {
			continue
		}
		if verifyEdDSA(c, a, pubkeyEnc) {
			out := make([]byte, c.EncodingLen())
			a.FillBytes(out)
			return out, true, nil
		}
	}
	return nil, false, nil
}
