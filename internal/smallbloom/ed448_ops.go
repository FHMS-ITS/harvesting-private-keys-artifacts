package smallbloom

import (
	"crypto/sha256"
	"encoding/binary"

	"github.com/cloudflare/circl/ecc/goldilocks"
)

type ed448Ops struct{}

func ed448Scalar(k uint64) *goldilocks.Scalar {
	var s goldilocks.Scalar
	var le [goldilocks.ScalarSize]byte
	binary.LittleEndian.PutUint64(le[:8], k)
	s.FromBytes(le[:])
	return &s
}

func ed448Encode(p *goldilocks.Point) []byte {
	out := make([]byte, 57)
	if err := p.ToBytes(out); err != nil {
		panic("smallbloom: ed448 point encode failed: " + err.Error())
	}
	return out
}

func (ed448Ops) walkSegment(start, end uint64, fn func(r []byte) error) error {
	if start >= end {
		return nil
	}
	var crv goldilocks.Curve
	b := crv.Generator()
	cur := crv.ScalarBaseMult(ed448Scalar(start))
	for k := start; k < end; k++ {
		if err := fn(ed448Encode(cur)); err != nil {
			return err
		}
		cur = crv.Add(cur, b)
	}
	return nil
}

func (ed448Ops) newConfirmer(maxBits int) (Confirmer, error) {
	return newEd448Confirm(maxBits)
}

func (ed448Ops) generatorDigest() [32]byte {
	h := sha256.New()
	var crv goldilocks.Curve
	b := crv.Generator()
	cur := crv.Generator()
	for i := 0; i < 8; i++ {
		h.Write(ed448Encode(cur))
		cur = crv.Add(cur, b)
	}
	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out
}
