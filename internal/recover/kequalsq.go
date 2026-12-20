package recover

import (
	"fmt"
	"math/big"

	"bn/internal/curve"
	"bn/internal/eddsa"
)

func RecoverKEqualsQx(c curve.Curve, pubkey []byte, sig Sig) ([]byte, bool, error) {
	q, err := c.SEC1Decompress(pubkey)
	if err != nil {
		return nil, false, fmt.Errorf("recover k==qx: decode pubkey: %w", err)
	}
	return recoverKnownCandidateECDSA(c, pubkey, sig, q.X)
}

func RecoverKEqualsQy(c curve.Curve, pubkey []byte, sig Sig) ([]byte, bool, error) {
	q, err := c.SEC1Decompress(pubkey)
	if err != nil {
		return nil, false, fmt.Errorf("recover k==qy: decode pubkey: %w", err)
	}
	return recoverKnownCandidateECDSA(c, pubkey, sig, q.Y)
}

func KEqualsQyTarget(c curve.Curve, pubkey []byte) (*big.Int, error) {
	q, err := c.SEC1Decompress(pubkey)
	if err != nil {
		return nil, fmt.Errorf("recover k==qy target: decode pubkey: %w", err)
	}
	return coordTargetECDSA(c, q.Y), nil
}

func KEqualsQxTarget(c curve.Curve, pubkey []byte) (*big.Int, error) {
	q, err := c.SEC1Decompress(pubkey)
	if err != nil {
		return nil, fmt.Errorf("recover k==qx target: decode pubkey: %w", err)
	}
	return coordTargetECDSA(c, q.X), nil
}

func coordTargetECDSA(c curve.Curve, coord *big.Int) *big.Int {
	n := c.Order()
	cand := new(big.Int).Mod(coord, n)
	if cand.Sign() == 0 {
		return nil
	}
	p := c.ScalarMulGenerator(cand)
	if p.Infinity {
		return nil
	}
	return new(big.Int).Mod(p.X, n)
}

func RecoverKEqualsQxSchnorr(c curve.Curve, pubkeyX []byte, sig Sig, normalized bool) ([]byte, bool, error) {
	qx := new(big.Int).SetBytes(pubkeyX)
	return recoverKnownCandidateSchnorr(c, pubkeyX, sig, qx, normalized)
}

func RecoverKEqualsQySchnorr(c curve.Curve, pubkeyX []byte, sig Sig, normalized bool) ([]byte, bool, error) {
	qy, err := schnorrQy(c, pubkeyX)
	if err != nil {
		return nil, false, err
	}
	return recoverKnownCandidateSchnorr(c, pubkeyX, sig, qy, normalized)
}

func schnorrQy(c curve.Curve, pubkeyX []byte) (*big.Int, error) {
	comp := make([]byte, 1+len(pubkeyX))
	comp[0] = 0x02
	copy(comp[1:], pubkeyX)
	q, err := c.SEC1Decompress(comp)
	if err != nil {
		return nil, fmt.Errorf("recover k==qy schnorr: lift pubkeyX: %w", err)
	}
	return q.Y, nil
}

func KEqualsQxTargetSchnorr(c curve.Curve, pubkeyX []byte) *big.Int {
	return coordTargetSchnorr(c, new(big.Int).SetBytes(pubkeyX))
}

func KEqualsQyTargetSchnorr(c curve.Curve, pubkeyX []byte) (*big.Int, error) {
	qy, err := schnorrQy(c, pubkeyX)
	if err != nil {
		return nil, err
	}
	return coordTargetSchnorr(c, qy), nil
}

func coordTargetSchnorr(c curve.Curve, coord *big.Int) *big.Int {
	n := c.Order()
	cand := new(big.Int).Mod(coord, n)
	if cand.Sign() == 0 {
		return nil
	}
	p := c.ScalarMulGenerator(cand)
	if p.Infinity {
		return nil
	}
	return new(big.Int).Set(p.X)
}

func RecoverKEqualsQxEdDSA(c eddsa.Curve, pubkeyEnc []byte, sig Sig) ([]byte, bool, error) {
	x, _, err := c.PubkeyAffine(pubkeyEnc)
	if err != nil {
		return nil, false, fmt.Errorf("recover k==qx eddsa: %w", err)
	}
	return RecoverHEqualsDEdDSA(c, pubkeyEnc, sig, x)
}

func RecoverKEqualsQyEdDSA(c eddsa.Curve, pubkeyEnc []byte, sig Sig) ([]byte, bool, error) {
	_, y, err := c.PubkeyAffine(pubkeyEnc)
	if err != nil {
		return nil, false, fmt.Errorf("recover k==qy eddsa: %w", err)
	}
	return RecoverHEqualsDEdDSA(c, pubkeyEnc, sig, y)
}

func KEqualsQxTargetEdDSA(c eddsa.Curve, pubkeyEnc []byte) (*big.Int, error) {
	x, _, err := c.PubkeyAffine(pubkeyEnc)
	if err != nil {
		return nil, fmt.Errorf("recover k==qx eddsa target: %w", err)
	}
	return coordTargetEdDSA(c, x), nil
}

func KEqualsQyTargetEdDSA(c eddsa.Curve, pubkeyEnc []byte) (*big.Int, error) {
	_, y, err := c.PubkeyAffine(pubkeyEnc)
	if err != nil {
		return nil, fmt.Errorf("recover k==qy eddsa target: %w", err)
	}
	return coordTargetEdDSA(c, y), nil
}

func coordTargetEdDSA(c eddsa.Curve, coord *big.Int) *big.Int {
	cand := new(big.Int).Mod(coord, c.Order())
	if cand.Sign() == 0 {
		return nil
	}
	return maskedEncodingInt(c.ScalarMulBaseEncoded(cand))
}
