package curve

import (
	"crypto/sha256"
	"math/big"
)

func (c Curve) Bip340Challenge(rX, pX, h *big.Int) *big.Int {
	tag := sha256.Sum256([]byte("BIP0340/challenge"))
	w := c.FieldBytes()
	hsh := sha256.New()
	hsh.Write(tag[:])
	hsh.Write(tag[:])
	hsh.Write(beFixed(rX, w))
	hsh.Write(beFixed(pX, w))
	hsh.Write(beFixed(h, w))
	e := new(big.Int).SetBytes(hsh.Sum(nil))
	return e.Mod(e, c.Order())
}

func (c Curve) EvenYCanonical(d *big.Int) (dCanon, pX *big.Int) {
	q := c.ScalarMulGenerator(d)
	if q.Y.Bit(0) == 0 {
		return new(big.Int).Set(d), new(big.Int).Set(q.X)
	}
	return new(big.Int).Sub(c.Order(), d), new(big.Int).Set(q.X)
}

func beFixed(v *big.Int, width int) []byte {
	out := make([]byte, width)
	v.FillBytes(out)
	return out
}
