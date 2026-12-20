package skipset

import (
	"crypto/sha256"
	"fmt"
	"math/big"
)

const identityWidth = 16

const scalarBytes = 32

func IdentityHash(q, r, msgHash []byte) ([identityWidth]byte, error) {
	var out [identityWidth]byte
	if len(q) == 0 {
		return out, fmt.Errorf("skipset: empty pubkey Q")
	}
	if len(msgHash) != scalarBytes {
		return out, fmt.Errorf("skipset: msg_hash must be %d bytes, got %d", scalarBytes, len(msgHash))
	}
	r32, err := normalizeScalar(r)
	if err != nil {
		return out, fmt.Errorf("skipset: normalize r: %w", err)
	}
	h := sha256.New()
	h.Write(q)
	h.Write(r32[:])
	h.Write(msgHash)
	sum := h.Sum(nil)
	copy(out[:], sum[:identityWidth])
	return out, nil
}

func normalizeScalar(b []byte) ([scalarBytes]byte, error) {
	var out [scalarBytes]byte
	v := new(big.Int).SetBytes(b)
	if v.BitLen() > scalarBytes*8 {
		return out, fmt.Errorf("scalar exceeds %d bits (%d)", scalarBytes*8, v.BitLen())
	}
	v.FillBytes(out[:])
	return out, nil
}
