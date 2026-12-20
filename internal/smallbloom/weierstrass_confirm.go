package smallbloom

import (
	"bytes"
	"fmt"
	"math/big"

	"bn/internal/curve"
)

type weierstrassConfirm struct {
	c      curve.Curve
	baby   map[string]uint32
	negMG  curve.Point
	mBaby  uint64
	giantN uint64
	maxK   uint64
	flen   int
}

func newWeierstrassConfirm(c curve.Curve, maxBits int) (*weierstrassConfirm, error) {
	if maxBits < 1 || maxBits > MaxBitsCeiling {
		return nil, fmt.Errorf("smallbloom weierstrass confirm: maxBits %d out of range [1, %d]", maxBits, MaxBitsCeiling)
	}
	half := (maxBits + 1) / 2
	wc := &weierstrassConfirm{
		c:     c,
		mBaby: uint64(1) << uint(half),
		maxK:  uint64(1) << uint(maxBits),
		flen:  c.FieldBytes(),
	}
	wc.giantN = wc.maxK / wc.mBaby
	wc.baby = make(map[string]uint32, wc.mBaby)

	g := c.Generator()
	cur := g
	for j := uint64(1); j <= wc.mBaby; j++ {
		if cur.Infinity {
			return nil, fmt.Errorf("smallbloom weierstrass confirm: %d·G is infinity building the baby table", j)
		}
		wc.baby[string(fixedX(cur.X, wc.flen))] = uint32(j)
		if j < wc.mBaby {
			cur = c.Add(cur, g)
		}
	}
	wc.negMG = c.Negate(c.ScalarMulGenerator(new(big.Int).SetUint64(wc.mBaby)))
	return wc, nil
}

func (wc *weierstrassConfirm) Resolve(r []byte) (uint64, bool, error) {
	if len(r) != wc.flen {
		return 0, false, fmt.Errorf("smallbloom weierstrass confirm: r is %d bytes, want %d", len(r), wc.flen)
	}
	enc := make([]byte, 1+wc.flen)
	copy(enc[1:], r)
	for _, prefix := range []byte{0x02, 0x03} {
		enc[0] = prefix
		q, err := wc.c.SEC1Decompress(enc)
		if err != nil {
			continue
		}
		k, found, ferr := wc.findFrom(q, r)
		if ferr != nil {
			return 0, false, ferr
		}
		if found {
			return k, true, nil
		}
	}
	return 0, false, nil
}

func (wc *weierstrassConfirm) findFrom(q curve.Point, r []byte) (uint64, bool, error) {
	R := q
	for i := uint64(0); i < wc.giantN; i++ {
		var k uint64
		hit := false
		switch {
		case R.Infinity:
			k, hit = i*wc.mBaby, true
		default:
			if j, ok := wc.baby[string(fixedX(R.X, wc.flen))]; ok {
				k, hit = i*wc.mBaby+uint64(j), true
			}
		}
		if hit && k >= 1 && k < wc.maxK {
			if wc.reencodeMatches(k, r) {
				return k, true, nil
			}
			return 0, false, fmt.Errorf(
				"smallbloom weierstrass confirm: BSGS returned k=%d but x(k·G) != r — engine bug", k)
		}
		R = wc.c.Add(R, wc.negMG)
	}
	return 0, false, nil
}

func (wc *weierstrassConfirm) reencodeMatches(k uint64, r []byte) bool {
	p := wc.c.ScalarMulGenerator(new(big.Int).SetUint64(k))
	if p.Infinity {
		return false
	}
	return bytes.Equal(fixedX(p.X, wc.flen), r)
}

func fixedX(x *big.Int, flen int) []byte {
	b := make([]byte, flen)
	x.FillBytes(b)
	return b
}
