package smallbloom

import (
	"crypto/sha256"
	"encoding/binary"

	"filippo.io/edwards25519"
)

type ed25519Ops struct{}

func ed25519Scalar(k uint64) *edwards25519.Scalar {
	var le [32]byte
	binary.LittleEndian.PutUint64(le[:8], k)
	s, err := edwards25519.NewScalar().SetCanonicalBytes(le[:])
	if err != nil {
		panic("smallbloom: ed25519 scalar not canonical for small k: " + err.Error())
	}
	return s
}

func (ed25519Ops) walkSegment(start, end uint64, fn func(r []byte) error) error {
	if start >= end {
		return nil
	}
	b := edwards25519.NewGeneratorPoint()
	cur := new(edwards25519.Point).ScalarBaseMult(ed25519Scalar(start))
	for k := start; k < end; k++ {
		if err := fn(cur.Bytes()); err != nil {
			return err
		}
		cur.Add(cur, b)
	}
	return nil
}

func (ed25519Ops) newConfirmer(maxBits int) (Confirmer, error) {
	return newEd25519Confirm(maxBits)
}

func (ed25519Ops) generatorDigest() [32]byte {
	h := sha256.New()
	b := edwards25519.NewGeneratorPoint()
	cur := edwards25519.NewGeneratorPoint()
	for i := 0; i < 8; i++ {
		h.Write(cur.Bytes())
		cur.Add(cur, b)
	}
	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out
}
