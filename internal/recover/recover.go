package recover

import (
	"bytes"
	"fmt"
	"math/big"

	"bn/internal/curve"
	"bn/internal/eddsa"
)

type Sig struct {
	R, S, MsgHash *big.Int
}

func RecoverDupNonce(c curve.Curve, pubkey []byte, a, b Sig, normalized bool) ([]byte, bool, error) {
	if a.R.Cmp(b.R) != 0 {
		return nil, false, fmt.Errorf("recover: signatures do not share r")
	}
	n := c.Order()
	for _, v := range sVariants(n, a.S, b.S, normalized) {
		d, ok := recoverScalar(n, a.R, v.s1, v.s2, a.MsgHash, b.MsgHash)
		if !ok {
			continue
		}
		if verify(c, d, pubkey) {
			out := make([]byte, c.FieldBytes())
			d.FillBytes(out)
			return out, true, nil
		}
	}
	return nil, false, nil
}

func RecoverKEqualsD(c curve.Curve, pubkey []byte, sig Sig) ([]byte, bool, error) {
	q, err := c.SEC1Decompress(pubkey)
	if err != nil {
		return nil, false, fmt.Errorf("recover k==d: decode pubkey: %w", err)
	}
	n := c.Order()
	if sig.R.Cmp(new(big.Int).Mod(q.X, n)) != 0 {
		return nil, false, nil
	}
	for _, s := range []*big.Int{sig.S, new(big.Int).Sub(n, sig.S)} {
		den := new(big.Int).Sub(s, sig.R)
		den.Mod(den, n)
		denInv := new(big.Int).ModInverse(den, n)
		if denInv == nil {
			continue
		}
		d := new(big.Int).Mul(sig.MsgHash, denInv)
		d.Mod(d, n)
		if d.Sign() == 0 {
			continue
		}
		if verify(c, d, pubkey) {
			out := make([]byte, c.FieldBytes())
			d.FillBytes(out)
			return out, true, nil
		}
	}
	return nil, false, nil
}

func KEqualsDTarget(c curve.Curve, pubkey []byte) (*big.Int, error) {
	q, err := c.SEC1Decompress(pubkey)
	if err != nil {
		return nil, fmt.Errorf("recover k==d target: decode pubkey: %w", err)
	}
	return new(big.Int).Mod(q.X, c.Order()), nil
}

func RecoverDupNonceSchnorr(c curve.Curve, pubkeyX []byte, a, b Sig, normalized bool) ([]byte, bool, error) {
	if a.R.Cmp(b.R) != 0 {
		return nil, false, fmt.Errorf("recover schnorr: signatures do not share r")
	}
	n := c.Order()
	pX := new(big.Int).SetBytes(pubkeyX)
	e1 := c.Bip340Challenge(a.R, pX, a.MsgHash)
	e2 := c.Bip340Challenge(b.R, pX, b.MsgHash)
	de := new(big.Int).Sub(e1, e2)
	de.Mod(de, n)
	deInv := new(big.Int).ModInverse(de, n)
	if deInv == nil {
		return nil, false, nil
	}
	ds := new(big.Int).Sub(a.S, b.S)
	base := new(big.Int).Mul(ds, deInv)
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
	return nil, false, nil
}

func RecoverKEqualsDSchnorr(c curve.Curve, pubkeyX []byte, sig Sig, normalized bool) ([]byte, bool, error) {
	n := c.Order()
	pX := new(big.Int).SetBytes(pubkeyX)
	if sig.R.Cmp(pX) != 0 {
		return nil, false, nil
	}
	e := c.Bip340Challenge(sig.R, pX, sig.MsgHash)
	one := big.NewInt(1)
	for _, den := range []*big.Int{new(big.Int).Add(e, one), new(big.Int).Sub(e, one)} {
		den.Mod(den, n)
		inv := new(big.Int).ModInverse(den, n)
		if inv == nil {
			continue
		}
		base := new(big.Int).Mul(sig.S, inv)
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

func KEqualsDTargetSchnorr(pubkeyX []byte) *big.Int {
	return new(big.Int).SetBytes(pubkeyX)
}

func RecoverDupNonceEdDSA(c eddsa.Curve, pubkeyEnc []byte, a, b Sig) ([]byte, bool, error) {
	if a.R.Cmp(b.R) != 0 {
		return nil, false, fmt.Errorf("recover eddsa: signatures do not share R")
	}
	n := c.Order()
	de := new(big.Int).Sub(a.MsgHash, b.MsgHash)
	de.Mod(de, n)
	deInv := new(big.Int).ModInverse(de, n)
	if deInv == nil {
		return nil, false, nil
	}
	ds := new(big.Int).Sub(a.S, b.S)
	secret := new(big.Int).Mul(ds, deInv)
	secret.Mod(secret, n)
	if secret.Sign() == 0 {
		return nil, false, nil
	}
	if verifyEdDSA(c, secret, pubkeyEnc) {
		out := make([]byte, c.EncodingLen())
		secret.FillBytes(out)
		return out, true, nil
	}
	return nil, false, nil
}

func RecoverKEqualsDEdDSA(c eddsa.Curve, pubkeyEnc []byte, sig Sig) ([]byte, bool, error) {
	n := c.Order()
	rEnc := make([]byte, c.EncodingLen())
	sig.R.FillBytes(rEnc)
	if !maskedYEqual(rEnc, pubkeyEnc) {
		return nil, false, nil
	}
	one := big.NewInt(1)
	for _, den := range []*big.Int{new(big.Int).Add(sig.MsgHash, one), new(big.Int).Sub(sig.MsgHash, one)} {
		den.Mod(den, n)
		inv := new(big.Int).ModInverse(den, n)
		if inv == nil {
			continue
		}
		a := new(big.Int).Mul(sig.S, inv)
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

func maskedYEqual(encA, encB []byte) bool {
	if len(encA) != len(encB) || len(encA) == 0 {
		return false
	}
	last := len(encA) - 1
	for i := 0; i < last; i++ {
		if encA[i] != encB[i] {
			return false
		}
	}
	return encA[last]&0x7f == encB[last]&0x7f
}

func KEqualsDTargetEdDSA(pubkeyEnc []byte) *big.Int {
	return maskedEncodingInt(pubkeyEnc)
}

func maskedEncodingInt(enc []byte) *big.Int {
	v := new(big.Int).SetBytes(enc)
	return v.SetBit(v, 7, 0)
}

func NonceFromKey(c curve.Curve, d *big.Int, sig Sig) (*big.Int, bool) {
	n := c.Order()
	sInv := new(big.Int).ModInverse(sig.S, n)
	if sInv == nil {
		return nil, false
	}
	k := new(big.Int).Mul(sig.R, d)
	k.Add(k, sig.MsgHash)
	k.Mul(k, sInv)
	k.Mod(k, n)
	if k.Sign() == 0 {
		return nil, false
	}
	return k, true
}

func KeyFromKnownNonce(c curve.Curve, k *big.Int, sig Sig, pubkey []byte) ([]byte, bool, error) {
	n := c.Order()
	rInv := new(big.Int).ModInverse(sig.R, n)
	if rInv == nil {
		return nil, false, nil
	}
	for _, kc := range []*big.Int{k, new(big.Int).Sub(n, k)} {
		d := new(big.Int).Mul(sig.S, kc)
		d.Sub(d, sig.MsgHash)
		d.Mul(d, rInv)
		d.Mod(d, n)
		if d.Sign() == 0 {
			continue
		}
		if verify(c, d, pubkey) {
			out := make([]byte, c.FieldBytes())
			d.FillBytes(out)
			return out, true, nil
		}
	}
	return nil, false, nil
}

func NonceFromKeySchnorr(c curve.Curve, dCanon *big.Int, pubkeyX []byte, sig Sig) (*big.Int, bool) {
	n := c.Order()
	pX := new(big.Int).SetBytes(pubkeyX)
	e := c.Bip340Challenge(sig.R, pX, sig.MsgHash)
	k := new(big.Int).Mul(e, dCanon)
	k.Sub(sig.S, k)
	k.Mod(k, n)
	if k.Sign() == 0 {
		return nil, false
	}
	return k, true
}

func KeyFromKnownNonceSchnorr(c curve.Curve, k *big.Int, pubkeyX []byte, sig Sig, normalized bool) ([]byte, bool, error) {
	n := c.Order()
	pX := new(big.Int).SetBytes(pubkeyX)
	e := c.Bip340Challenge(sig.R, pX, sig.MsgHash)
	eInv := new(big.Int).ModInverse(e, n)
	if eInv == nil {
		return nil, false, nil
	}
	for _, kc := range nonceVariants(n, k, normalized) {
		base := new(big.Int).Sub(sig.S, kc)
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

func NonceFromKeyEdDSA(c eddsa.Curve, a *big.Int, sig Sig) (*big.Int, bool) {
	n := c.Order()
	k := new(big.Int).Mul(sig.MsgHash, a)
	k.Sub(sig.S, k)
	k.Mod(k, n)
	if k.Sign() == 0 {
		return nil, false
	}
	return k, true
}

func KeyFromKnownNonceEdDSA(c eddsa.Curve, k *big.Int, sig Sig, pubkeyEnc []byte) ([]byte, bool, error) {
	n := c.Order()
	eInv := new(big.Int).ModInverse(sig.MsgHash, n)
	if eInv == nil {
		return nil, false, nil
	}
	a := new(big.Int).Sub(sig.S, k)
	a.Mul(a, eInv)
	a.Mod(a, n)
	if a.Sign() == 0 {
		return nil, false, nil
	}
	if verifyEdDSA(c, a, pubkeyEnc) {
		out := make([]byte, c.EncodingLen())
		a.FillBytes(out)
		return out, true, nil
	}
	return nil, false, nil
}

func verifyEdDSA(c eddsa.Curve, a *big.Int, pubkeyEnc []byte) bool {
	return bytes.Equal(c.ScalarMulBaseEncoded(a), pubkeyEnc)
}

func nonceVariants(n, k *big.Int, normalized bool) []*big.Int {
	if normalized {
		return []*big.Int{k}
	}
	return []*big.Int{k, new(big.Int).Sub(n, k)}
}

func dCanonVariants(n, base *big.Int, normalized bool) []*big.Int {
	if normalized {
		return []*big.Int{base}
	}
	return []*big.Int{base, new(big.Int).Sub(n, base)}
}

func verifySchnorr(c curve.Curve, dCanon, pubkeyX *big.Int) bool {
	q := c.ScalarMulGenerator(dCanon)
	if q.Y.Bit(0) != 0 {
		return false
	}
	return q.X.Cmp(pubkeyX) == 0
}

type sPair struct{ s1, s2 *big.Int }

func sVariants(n, s1, s2 *big.Int, normalized bool) []sPair {
	if !normalized {
		return []sPair{{s1, s2}}
	}
	neg := func(s *big.Int) *big.Int { return new(big.Int).Sub(n, s) }
	return []sPair{{s1, s2}, {neg(s1), s2}, {s1, neg(s2)}, {neg(s1), neg(s2)}}
}

func recoverScalar(n, r, s1, s2, m1, m2 *big.Int) (*big.Int, bool) {
	den := new(big.Int).Sub(s1, s2)
	den.Mod(den, n)
	denInv := new(big.Int).ModInverse(den, n)
	if denInv == nil {
		return nil, false
	}
	k := new(big.Int).Sub(m1, m2)
	k.Mul(k, denInv)
	k.Mod(k, n)
	rInv := new(big.Int).ModInverse(r, n)
	if rInv == nil {
		return nil, false
	}
	d := new(big.Int).Mul(s1, k)
	d.Sub(d, m1)
	d.Mul(d, rInv)
	d.Mod(d, n)
	if d.Sign() == 0 {
		return nil, false
	}
	return d, true
}

func verify(c curve.Curve, d *big.Int, pubkey []byte) bool {
	got := c.SEC1Compress(c.ScalarMulGenerator(d))
	if len(got) != len(pubkey) {
		return false
	}
	for i := range got {
		if got[i] != pubkey[i] {
			return false
		}
	}
	return true
}

func KeyFromScalarECDSA(c curve.Curve, pubkey []byte, k *big.Int) ([]byte, bool, error) {
	n := c.Order()
	for _, d := range []*big.Int{k, new(big.Int).Sub(n, k)} {
		if d.Sign() == 0 {
			continue
		}
		if verify(c, d, pubkey) {
			out := make([]byte, c.FieldBytes())
			d.FillBytes(out)
			return out, true, nil
		}
	}
	return nil, false, nil
}

func KeyFromScalarSchnorr(c curve.Curve, pubkey []byte, k *big.Int) ([]byte, bool, error) {
	n := c.Order()
	pX := new(big.Int).SetBytes(pubkey)
	for _, d := range []*big.Int{k, new(big.Int).Sub(n, k)} {
		if d.Sign() == 0 {
			continue
		}
		if verifySchnorr(c, d, pX) {
			out := make([]byte, c.FieldBytes())
			d.FillBytes(out)
			return out, true, nil
		}
	}
	return nil, false, nil
}

func KeyFromScalarEdDSA(c eddsa.Curve, pubkey []byte, k *big.Int) ([]byte, bool, error) {
	L := c.Order()
	for _, a := range []*big.Int{k, new(big.Int).Sub(L, k)} {
		if a.Sign() == 0 {
			continue
		}
		if verifyEdDSA(c, a, pubkey) {
			out := make([]byte, c.EncodingLen())
			a.FillBytes(out)
			return out, true, nil
		}
	}
	return nil, false, nil
}
