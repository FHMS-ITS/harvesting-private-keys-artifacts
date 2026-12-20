package eddsa

import (
	"fmt"
	"math/big"

	"filippo.io/edwards25519"
	"filippo.io/edwards25519/field"
	"github.com/cloudflare/circl/ecc/goldilocks"
	fp "github.com/cloudflare/circl/math/fp448"
)

func (c Curve) PubkeyAffine(enc []byte) (x, y *big.Int, err error) {
	if len(enc) != c.EncodingLen() {
		return nil, nil, fmt.Errorf("eddsa affine: encoding length %d, want %d", len(enc), c.EncodingLen())
	}
	switch c {
	case Ed25519:
		p, err := new(edwards25519.Point).SetBytes(enc)
		if err != nil {
			return nil, nil, fmt.Errorf("eddsa affine: decode ed25519 point: %w", err)
		}
		bigX, bigY, bigZ, _ := p.ExtendedCoordinates()
		zInv := new(field.Element).Invert(bigZ)
		xe := new(field.Element).Multiply(bigX, zInv)
		ye := new(field.Element).Multiply(bigY, zInv)
		return leBytesToBig(xe.Bytes()), leBytesToBig(ye.Bytes()), nil
	case Ed448:
		p, err := goldilocks.FromBytes(enc)
		if err != nil {
			return nil, nil, fmt.Errorf("eddsa affine: decode ed448 point: %w", err)
		}
		xe, ye := p.ToAffine()
		var xb, yb [fp.Size]byte
		if err := fp.ToBytes(xb[:], &xe); err != nil {
			return nil, nil, fmt.Errorf("eddsa affine: ed448 x to bytes: %w", err)
		}
		if err := fp.ToBytes(yb[:], &ye); err != nil {
			return nil, nil, fmt.Errorf("eddsa affine: ed448 y to bytes: %w", err)
		}
		return leBytesToBig(xb[:]), leBytesToBig(yb[:]), nil
	default:
		return nil, nil, fmt.Errorf("eddsa affine: invalid curve %d", int(c))
	}
}

func leBytesToBig(le []byte) *big.Int {
	be := make([]byte, len(le))
	for i, b := range le {
		be[len(le)-1-i] = b
	}
	return new(big.Int).SetBytes(be)
}
