package pgstore_test

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"math/big"
	"testing"

	"bn/internal/curve"
	"bn/internal/pgstore"
)

func testScalarBytes(seed uint64) []byte {
	h := sha256.Sum256(binary.BigEndian.AppendUint64(nil, seed))
	x := new(big.Int).SetBytes(h[:])
	n, _ := new(big.Int).SetString("FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141", 16)
	x.Mod(x, new(big.Int).Sub(n, big.NewInt(1)))
	x.Add(x, big.NewInt(1))
	out := make([]byte, 32)
	x.FillBytes(out)
	return out
}

func testPubkeyBytes(seed uint64) []byte {
	d := new(big.Int).SetBytes(testScalarBytes(seed))
	return curve.Secp256k1.SEC1Compress(curve.Secp256k1.ScalarMulGenerator(d))
}

func containsSig(set []pgstore.SignatureRef, want pgstore.SignatureRef) bool {
	for _, g := range set {
		if bytes.Equal(g.R, want.R) && bytes.Equal(g.MsgHash, want.MsgHash) {
			return true
		}
	}
	return false
}

func replaySigRefs(t *testing.T, blob map[string]any) []pgstore.SignatureRef {
	t.Helper()
	raw, ok := blob["signatures"].([]any)
	if !ok {
		t.Fatalf("replay blob has no signatures array: %v", blob["signatures"])
	}
	out := make([]pgstore.SignatureRef, 0, len(raw))
	for _, entry := range raw {
		m, ok := entry.(map[string]any)
		if !ok {
			t.Fatalf("replay signature entry is not an object: %v", entry)
		}
		rHex, _ := m["r"].(string)
		hHex, _ := m["msg_hash"].(string)
		r, err := hex.DecodeString(rHex)
		if err != nil {
			t.Fatalf("decode replay r %q: %v", rHex, err)
		}
		h, err := hex.DecodeString(hHex)
		if err != nil {
			t.Fatalf("decode replay msg_hash %q: %v", hHex, err)
		}
		out = append(out, pgstore.SignatureRef{R: r, MsgHash: h})
	}
	return out
}
