package smallbloom

import (
	"fmt"

	"github.com/cloudflare/circl/ecc/goldilocks"
)

type ed448Confirm struct {
	baby   map[string]uint32
	negMB  *goldilocks.Point
	mBaby  uint64
	giantN uint64
	maxK   uint64
}

func newEd448Confirm(maxBits int) (*ed448Confirm, error) {
	if maxBits < 1 || maxBits > MaxBitsCeiling {
		return nil, fmt.Errorf("smallbloom ed448 confirm: maxBits %d out of range [1, %d]", maxBits, MaxBitsCeiling)
	}
	half := (maxBits + 1) / 2
	c := &ed448Confirm{
		mBaby: uint64(1) << uint(half),
		maxK:  uint64(1) << uint(maxBits),
	}
	c.giantN = c.maxK / c.mBaby
	c.baby = make(map[string]uint32, c.mBaby)

	var crv goldilocks.Curve
	b := crv.Generator()
	cur := crv.Generator()
	for j := uint64(1); j <= c.mBaby; j++ {
		c.baby[string(ed448Encode(cur))] = uint32(j)
		if j < c.mBaby {
			cur = crv.Add(cur, b)
		}
	}
	neg := *crv.ScalarBaseMult(ed448Scalar(c.mBaby))
	neg.Neg()
	c.negMB = &neg
	return c, nil
}

func (c *ed448Confirm) Resolve(r []byte) (uint64, bool, error) {
	if len(r) != 57 {
		return 0, false, fmt.Errorf("smallbloom ed448 confirm: r is %d bytes, want 57", len(r))
	}
	q, err := goldilocks.FromBytes(r)
	if err != nil {
		return 0, false, nil
	}
	if k, found, ferr := c.findFrom(q); ferr != nil || found {
		return k, found, ferr
	}
	negQ := *q
	negQ.Neg()
	return c.findFrom(&negQ)
}

func (c *ed448Confirm) findFrom(point *goldilocks.Point) (uint64, bool, error) {
	var crv goldilocks.Curve
	R := *point
	for i := uint64(0); i < c.giantN; i++ {
		var k uint64
		hit := false
		switch {
		case R.IsIdentity():
			k, hit = i*c.mBaby, true
		default:
			if j, ok := c.baby[string(ed448Encode(&R))]; ok {
				k, hit = i*c.mBaby+uint64(j), true
			}
		}
		if hit && k >= 1 && k < c.maxK {
			if crv.ScalarBaseMult(ed448Scalar(k)).IsEqual(point) {
				return k, true, nil
			}
			return 0, false, fmt.Errorf(
				"smallbloom ed448 confirm: BSGS returned k=%d but k·B != swept point — engine bug", k)
		}
		R.Add(c.negMB)
	}
	return 0, false, nil
}
