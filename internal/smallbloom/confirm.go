package smallbloom

import (
	"encoding/binary"
	"fmt"

	secp "github.com/decred/dcrd/dcrec/secp256k1/v4"
)

type secp256k1Confirm struct {
	baby   map[[32]byte]uint32
	negMG  secp.JacobianPoint
	mBaby  uint64
	giantN uint64
	maxK   uint64
}

func newSecp256k1Confirm(maxBits int) (*secp256k1Confirm, error) {
	if maxBits < 1 || maxBits > MaxBitsCeiling {
		return nil, fmt.Errorf("smallbloom confirm: maxBits %d out of range [1, %d]", maxBits, MaxBitsCeiling)
	}
	half := (maxBits + 1) / 2
	c := &secp256k1Confirm{
		mBaby: uint64(1) << uint(half),
		maxK:  uint64(1) << uint(maxBits),
	}
	c.giantN = c.maxK / c.mBaby
	c.baby = make(map[[32]byte]uint32, c.mBaby)

	var j uint32
	if err := forEachSmallXSegment(1, c.mBaby+1, func(x []byte) error {
		j++
		var key [32]byte
		copy(key[:], x)
		c.baby[key] = j
		return nil
	}); err != nil {
		return nil, fmt.Errorf("smallbloom confirm: build baby table: %w", err)
	}

	var s secp.ModNScalar
	s.SetInt(uint32(c.mBaby))
	s.Negate()
	secp.ScalarBaseMultNonConst(&s, &c.negMG)
	c.negMG.ToAffine()
	return c, nil
}

func (c *secp256k1Confirm) Resolve(r []byte) (uint64, bool, error) {
	if len(r) != 32 {
		return 0, false, fmt.Errorf("smallbloom confirm: r is %d bytes, want 32", len(r))
	}
	var rr [32]byte
	copy(rr[:], r)

	var buf [33]byte
	copy(buf[1:], rr[:])
	for _, prefix := range []byte{0x02, 0x03} {
		buf[0] = prefix
		pk, err := secp.ParsePubKey(buf[:])
		if err != nil {
			continue
		}
		var q secp.JacobianPoint
		pk.AsJacobian(&q)
		q.ToAffine()
		k, found, ferr := c.findFrom(q, rr)
		if ferr != nil {
			return 0, false, ferr
		}
		if found {
			return k, true, nil
		}
	}
	return 0, false, nil
}

func (c *secp256k1Confirm) findFrom(q secp.JacobianPoint, r [32]byte) (uint64, bool, error) {
	var R secp.JacobianPoint
	R.Set(&q)
	xs := make([]secp.FieldVal, batchSeg)
	zs := make([]secp.FieldVal, batchSeg)
	out := make([]secp.FieldVal, batchSeg)
	inf := make([]bool, batchSeg)
	var one secp.FieldVal
	one.SetInt(1)

	for base := uint64(0); base < c.giantN; base += batchSeg {
		seg := batchSeg
		if rem := c.giantN - base; rem < uint64(seg) {
			seg = int(rem)
		}
		for t := 0; t < seg; t++ {
			if R.Z.IsZero() {
				inf[t] = true
				xs[t].Set(&R.X)
				zs[t].Set(&one)
			} else {
				inf[t] = false
				xs[t].Set(&R.X)
				zs[t].Set(&R.Z)
			}
			secp.AddNonConst(&R, &c.negMG, &R)
		}
		batchAffineX(xs[:seg], zs[:seg], out[:seg])
		for t := 0; t < seg; t++ {
			i := base + uint64(t)
			var k uint64
			hit := false
			switch {
			case inf[t]:
				k, hit = i*c.mBaby, true
			default:
				if j, ok := c.baby[*out[t].Bytes()]; ok {
					k, hit = i*c.mBaby+uint64(j), true
				}
			}
			if hit && k >= 1 && k < c.maxK {
				if reencodeX(k) == r {
					return k, true, nil
				}
				return 0, false, fmt.Errorf(
					"smallbloom confirm: BSGS returned k=%d but x(k·G) != r — engine bug", k)
			}
		}
	}
	return 0, false, nil
}

func reencodeX(k uint64) [32]byte {
	var s secp.ModNScalar
	var b [32]byte
	binary.BigEndian.PutUint64(b[24:], k)
	s.SetBytes(&b)
	var p secp.JacobianPoint
	secp.ScalarBaseMultNonConst(&s, &p)
	p.ToAffine()
	return *p.X.Bytes()
}
