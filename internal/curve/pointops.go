package curve

import "math/big"

func (c Curve) Add(a, b Point) Point {
	return c.add(a, b, c.p())
}

func (c Curve) Negate(p Point) Point {
	if p.Infinity {
		return Point{Infinity: true}
	}
	negY := new(big.Int).Sub(c.p().p, p.Y)
	negY.Mod(negY, c.p().p)
	return Point{X: new(big.Int).Set(p.X), Y: negY}
}
