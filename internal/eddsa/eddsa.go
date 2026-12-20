package eddsa

import (
	"crypto/sha3"
	"crypto/sha512"
	"math/big"

	"filippo.io/edwards25519"
	"github.com/cloudflare/circl/ecc/goldilocks"
)

type Curve uint8

const (
	Ed25519 Curve = 8
	Ed448   Curve = 9
)

var All = []Curve{Ed25519, Ed448}

var ed25519Order = mustHex("1000000000000000000000000000000014DEF9DEA2F79CD65812631A5CF5D3ED")

var ed448Order = mustHex(
	"3FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF7CCA23E9C44EDB49AED63690216CC2728DC58F552378C292AB5844F3")

func mustHex(s string) *big.Int {
	n, ok := new(big.Int).SetString(s, 16)
	if !ok {
		panic("eddsa: static order is not valid hex: " + s)
	}
	return n
}

func FromInt(v int) (Curve, bool) {
	switch Curve(v) {
	case Ed25519:
		return Ed25519, true
	case Ed448:
		return Ed448, true
	default:
		return 0, false
	}
}

func (c Curve) Order() *big.Int {
	switch c {
	case Ed25519:
		return new(big.Int).Set(ed25519Order)
	case Ed448:
		return new(big.Int).Set(ed448Order)
	default:
		panic("eddsa: Order on an invalid curve")
	}
}

func (c Curve) EncodingLen() int {
	switch c {
	case Ed25519:
		return 32
	case Ed448:
		return 57
	default:
		panic("eddsa: EncodingLen on an invalid curve")
	}
}

func (c Curve) CanonicalName() string {
	switch c {
	case Ed25519:
		return "edwards25519"
	case Ed448:
		return "edwards448"
	default:
		panic("eddsa: CanonicalName on an invalid curve")
	}
}

func (c Curve) ScalarMulBaseEncoded(k *big.Int) []byte {
	kRed := new(big.Int).Mod(k, c.Order())
	switch c {
	case Ed25519:
		s, err := edwards25519.NewScalar().SetCanonicalBytes(littleEndian(kRed, 32))
		if err != nil {
			panic("eddsa: ed25519 scalar not canonical despite k mod L: " + err.Error())
		}
		return new(edwards25519.Point).ScalarBaseMult(s).Bytes()
	case Ed448:
		var s goldilocks.Scalar
		s.FromBytes(littleEndian(kRed, goldilocks.ScalarSize))
		var crv goldilocks.Curve
		p := crv.ScalarBaseMult(&s)
		out := make([]byte, c.EncodingLen())
		if err := p.ToBytes(out); err != nil {
			panic("eddsa: ed448 point encode failed: " + err.Error())
		}
		return out
	default:
		panic("eddsa: ScalarMulBaseEncoded on an invalid curve")
	}
}

func (c Curve) PointIsValid(enc []byte) bool {
	if len(enc) != c.EncodingLen() {
		return false
	}
	switch c {
	case Ed25519:
		_, err := new(edwards25519.Point).SetBytes(enc)
		return err == nil
	case Ed448:
		_, err := goldilocks.FromBytes(enc)
		return err == nil
	default:
		return false
	}
}

func (c Curve) Challenge(rEnc, aEnc, m []byte) *big.Int {
	switch c {
	case Ed25519:
		h := sha512.New()
		h.Write(rEnc)
		h.Write(aEnc)
		h.Write(m)
		return reduceLE(h.Sum(nil), ed25519Order)
	case Ed448:
		x := sha3.NewSHAKE256()
		x.Write([]byte("SigEd448"))
		x.Write([]byte{0x00, 0x00})
		x.Write(rEnc)
		x.Write(aEnc)
		x.Write(m)
		return reduceLE(shakeRead114(x), ed448Order)
	default:
		panic("eddsa: Challenge on an invalid curve")
	}
}

func (c Curve) DroppedPrefixNonce(m []byte) []byte {
	out := make([]byte, c.EncodingLen())
	switch c {
	case Ed25519:
		digest := sha512.Sum512(m)
		reduceLE(digest[:], ed25519Order).FillBytes(out)
	case Ed448:
		x := sha3.NewSHAKE256()
		x.Write(m)
		reduceLE(shakeRead114(x), ed448Order).FillBytes(out)
	default:
		panic("eddsa: DroppedPrefixNonce on an invalid curve")
	}
	return out
}

func shakeRead114(x *sha3.SHAKE) []byte {
	out := make([]byte, 114)
	if _, err := x.Read(out); err != nil {
		panic("eddsa: SHAKE256 read cannot fail: " + err.Error())
	}
	return out
}

func reduceLE(le []byte, l *big.Int) *big.Int {
	be := make([]byte, len(le))
	for i, b := range le {
		be[len(le)-1-i] = b
	}
	n := new(big.Int).SetBytes(be)
	return n.Mod(n, l)
}

func littleEndian(v *big.Int, width int) []byte {
	be := make([]byte, width)
	v.FillBytes(be)
	for i, j := 0, width-1; i < j; i, j = i+1, j-1 {
		be[i], be[j] = be[j], be[i]
	}
	return be
}
