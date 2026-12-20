package skipset

import (
	"bytes"
	"encoding/hex"
	"testing"
)

func mustHex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatalf("bad hex %q: %v", s, err)
	}
	return b
}

const (
	qHex = "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"
	rHex = "0000000000000000000000000000000000000000000000000000000000000001"
	hHex = "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff"
)

func TestIdentityHash_NormalizesRAndDistinguishesInputs(t *testing.T) {
	q := mustHex(t, qHex)
	r := mustHex(t, rHex)
	h := mustHex(t, hHex)

	base, err := IdentityHash(q, r, h)
	if err != nil {
		t.Fatalf("IdentityHash: %v", err)
	}
	if len(base) != 16 {
		t.Fatalf("identity width = %d, want 16", len(base))
	}

	again, err := IdentityHash(q, r, h)
	if err != nil {
		t.Fatalf("IdentityHash (repeat): %v", err)
	}
	if base != again {
		t.Fatalf("IdentityHash not deterministic: %x vs %x", base, again)
	}

	unpadded, err := IdentityHash(q, []byte{0x01}, h)
	if err != nil {
		t.Fatalf("IdentityHash (unpadded r): %v", err)
	}
	if unpadded != base {
		t.Fatalf("r-normalization failed: padded %x != unpadded %x", base, unpadded)
	}

	q2 := bytes.Clone(q)
	q2[0] ^= 0x01
	other, err := IdentityHash(q2, r, h)
	if err != nil {
		t.Fatalf("IdentityHash (other q): %v", err)
	}
	if other == base {
		t.Fatalf("distinct pubkeys collided: %x", base)
	}
}

const goldenIdentity = "9f3cba5d4e9e5e18b55b337ef1a31eb6"

func TestIdentityHashGoldenVector(t *testing.T) {
	id, err := IdentityHash(mustHex(t, qHex), mustHex(t, rHex), mustHex(t, hHex))
	if err != nil {
		t.Fatalf("IdentityHash: %v", err)
	}
	if got := hex.EncodeToString(id[:]); got != goldenIdentity {
		t.Fatalf("golden identity = %s, want %s", got, goldenIdentity)
	}
}
