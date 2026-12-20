package smallbloom

import (
	"fmt"

	"filippo.io/edwards25519"
)

type ed25519Confirm struct {
	baby   map[string]uint32
	negMB  *edwards25519.Point
	mBaby  uint64
	giantN uint64
	maxK   uint64
}

func newEd25519Confirm(maxBits int) (*ed25519Confirm, error) {
	if maxBits < 1 || maxBits > MaxBitsCeiling {
		return nil, fmt.Errorf("smallbloom ed25519 confirm: maxBits %d out of range [1, %d]", maxBits, MaxBitsCeiling)
	}
	half := (maxBits + 1) / 2
	c := &ed25519Confirm{
		mBaby: uint64(1) << uint(half),
		maxK:  uint64(1) << uint(maxBits),
	}
	c.giantN = c.maxK / c.mBaby
	c.baby = make(map[string]uint32, c.mBaby)

	b := edwards25519.NewGeneratorPoint()
	cur := edwards25519.NewGeneratorPoint()
	for j := uint64(1); j <= c.mBaby; j++ {
		c.baby[string(cur.Bytes())] = uint32(j)
		if j < c.mBaby {
			cur.Add(cur, b)
		}
	}
	mB := new(edwards25519.Point).ScalarBaseMult(ed25519Scalar(c.mBaby))
	c.negMB = new(edwards25519.Point).Negate(mB)
	return c, nil
}

func (c *ed25519Confirm) Resolve(r []byte) (uint64, bool, error) {
	if len(r) != 32 {
		return 0, false, fmt.Errorf("smallbloom ed25519 confirm: r is %d bytes, want 32", len(r))
	}
	q, err := new(edwards25519.Point).SetBytes(r)
	if err != nil {
		return 0, false, nil
	}
	if k, found, ferr := c.findFrom(q); ferr != nil || found {
		return k, found, ferr
	}
	return c.findFrom(new(edwards25519.Point).Negate(q))
}

func (c *ed25519Confirm) findFrom(point *edwards25519.Point) (uint64, bool, error) {
	R := new(edwards25519.Point).Set(point)
	id := edwards25519.NewIdentityPoint()
	for i := uint64(0); i < c.giantN; i++ {
		var k uint64
		hit := false
		switch {
		case R.Equal(id) == 1:
			k, hit = i*c.mBaby, true
		default:
			if j, ok := c.baby[string(R.Bytes())]; ok {
				k, hit = i*c.mBaby+uint64(j), true
			}
		}
		if hit && k >= 1 && k < c.maxK {
			kB := new(edwards25519.Point).ScalarBaseMult(ed25519Scalar(k))
			if kB.Equal(point) == 1 {
				return k, true, nil
			}
			return 0, false, fmt.Errorf(
				"smallbloom ed25519 confirm: BSGS returned k=%d but k·B != swept point — engine bug", k)
		}
		R.Add(R, c.negMB)
	}
	return 0, false, nil
}
