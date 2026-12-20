package smallbloom

import (
	"crypto/sha256"
	"math/big"

	"bn/internal/curve"
)

type secp256k1Ops struct{}

func (secp256k1Ops) walkSegment(start, end uint64, fn func(r []byte) error) error {
	return forEachSmallXSegment(start, end, fn)
}

func (secp256k1Ops) newConfirmer(maxBits int) (Confirmer, error) {
	return newSecp256k1Confirm(maxBits)
}

func (secp256k1Ops) generatorDigest() [32]byte {
	h := sha256.New()
	var b [32]byte
	for k := int64(1); k <= 8; k++ {
		p := curve.Secp256k1.ScalarMulGenerator(big.NewInt(k))
		p.X.FillBytes(b[:])
		h.Write(b[:])
	}
	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out
}
