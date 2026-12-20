package curve

import (
	"fmt"
	"math/big"

	"filippo.io/nistec"
	secp "github.com/decred/dcrd/dcrec/secp256k1/v4"
)

func (c Curve) baseMulSecp256k1(k *big.Int) Point {
	kmod := new(big.Int).Mod(k, c.p().n)
	if kmod.Sign() == 0 {
		return Point{Infinity: true}
	}
	var s secp.ModNScalar
	s.SetByteSlice(kmod.FillBytes(make([]byte, 32)))
	var r secp.JacobianPoint
	secp.ScalarBaseMultNonConst(&s, &r)
	r.ToAffine()
	xb, yb := r.X.Bytes(), r.Y.Bytes()
	return Point{X: new(big.Int).SetBytes(xb[:]), Y: new(big.Int).SetBytes(yb[:])}
}

func (c Curve) baseMulNistec(k *big.Int) Point {
	n := c.p().n
	kmod := new(big.Int).Mod(k, n)
	if kmod.Sign() == 0 {
		return Point{Infinity: true}
	}
	scalar := kmod.FillBytes(make([]byte, (n.BitLen()+7)/8))

	var enc []byte
	var err error
	switch c {
	case Secp256r1:
		var p *nistec.P256Point
		p, err = nistec.NewP256Point().ScalarBaseMult(scalar)
		if err == nil {
			enc = p.Bytes()
		}
	case Secp384r1:
		var p *nistec.P384Point
		p, err = nistec.NewP384Point().ScalarBaseMult(scalar)
		if err == nil {
			enc = p.Bytes()
		}
	case Secp521r1:
		var p *nistec.P521Point
		p, err = nistec.NewP521Point().ScalarBaseMult(scalar)
		if err == nil {
			enc = p.Bytes()
		}
	default:
		panic(fmt.Sprintf("curve: baseMulNistec on non-NIST curve %d", c))
	}
	if err != nil {
		panic(fmt.Sprintf("curve: nistec base mult on curve %d: %v", c, err))
	}

	fb := c.FieldBytes()
	if len(enc) != 1+2*fb || enc[0] != 0x04 {
		panic(fmt.Sprintf("curve: unexpected nistec encoding length %d for curve %d", len(enc), c))
	}
	return Point{
		X: new(big.Int).SetBytes(enc[1 : 1+fb]),
		Y: new(big.Int).SetBytes(enc[1+fb : 1+2*fb]),
	}
}
