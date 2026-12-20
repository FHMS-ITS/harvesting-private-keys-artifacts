package smallbloom

import (
	"crypto/sha256"
	"fmt"
	"math/big"

	"bn/internal/curve"
)

type weierstrassOps struct {
	c curve.Curve
}

func (w weierstrassOps) walkSegment(start, end uint64, fn func(r []byte) error) error {
	if start >= end {
		return nil
	}
	c := w.c
	n := c.Order()
	g := c.Generator()
	cur := c.ScalarMulGenerator(new(big.Int).SetUint64(start))
	xb := make([]byte, c.FieldBytes())
	for k := start; k < end; k++ {
		if cur.Infinity {
			return fmt.Errorf("smallbloom: curve %d k=%d yields the point at infinity — "+
				"unreachable for k < 2^maxBits", int16(c), k)
		}
		if cur.X.Cmp(n) >= 0 {
			return fmt.Errorf("smallbloom: curve %d k=%d yields x >= n (reduced ECDSA r); "+
				"unreachable (E[#] = 2^32·(p−n)/p)", int16(c), k)
		}
		cur.X.FillBytes(xb)
		if err := fn(xb); err != nil {
			return err
		}
		cur = c.Add(cur, g)
	}
	return nil
}

func (w weierstrassOps) newConfirmer(maxBits int) (Confirmer, error) {
	return newWeierstrassConfirm(w.c, maxBits)
}

func (w weierstrassOps) generatorDigest() [32]byte {
	h := sha256.New()
	b := make([]byte, w.c.FieldBytes())
	for k := int64(1); k <= 8; k++ {
		p := w.c.ScalarMulGenerator(big.NewInt(k))
		p.X.FillBytes(b)
		h.Write(b)
	}
	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out
}
