package smallbloom

import (
	"math/big"
	"testing"

	"bn/internal/curve"
)

func kGEven(k int) bool {
	p := curve.Secp256k1.ScalarMulGenerator(big.NewInt(int64(k)))
	yb := make([]byte, 32)
	p.Y.FillBytes(yb)
	return yb[31]&1 == 0
}

func TestConfirmRoundTrips32(t *testing.T) {
	c, err := newSecp256k1Confirm(32)
	if err != nil {
		t.Fatalf("newSecp256k1Confirm: %v", err)
	}
	const m = 1 << 16
	edges := []int{
		1, 2, 3,
		m - 1, m, m + 1, 2 * m, 3 * m,
		1234567, 100000000,
		(1 << 32) - 1, (1 << 32) - m,
	}
	var even, odd int
	for _, k := range edges {
		if kGEven(k) {
			even++
		} else {
			odd++
		}
		got, found, err := c.Resolve(xOf(k))
		if err != nil {
			t.Fatalf("k=%d: Resolve errored (engine bug?): %v", k, err)
		}
		if !found || got != uint64(k) {
			t.Fatalf("k=%d: Resolve gave (%d, %v) — WRONG", k, got, found)
		}
	}
	if even == 0 || odd == 0 {
		t.Fatalf("test did not exercise both parities (even=%d odd=%d)", even, odd)
	}

	if k, found, err := c.Resolve(xOf((1 << 32) + 987654)); err != nil || found {
		t.Fatalf("on-curve FP resolved to (%d, %v, %v) — must be a clean non-match", k, found, err)
	}
	offCurve := make([]byte, 32)
	for i := range offCurve {
		offCurve[i] = byte(i*31 + 7)
	}
	if k, found, err := c.Resolve(offCurve); err != nil || found {
		t.Fatalf("off-curve FP resolved to (%d, %v, %v) — must be a clean non-match", k, found, err)
	}
}

func TestConfirmDerivedRange(t *testing.T) {
	const maxBits = 16
	c, err := newSecp256k1Confirm(maxBits)
	if err != nil {
		t.Fatalf("newSecp256k1Confirm: %v", err)
	}
	for _, k := range []int{1, 255, 256, 257, (1 << maxBits) - 1} {
		got, found, err := c.Resolve(xOf(k))
		if err != nil || !found || got != uint64(k) {
			t.Fatalf("k=%d: Resolve gave (%d, %v, %v)", k, got, found, err)
		}
	}
	if k, found, _ := c.Resolve(xOf(1 << maxBits)); found {
		t.Fatalf("k=2^%d out of range but resolved to %d", maxBits, k)
	}
}

func TestConfirmEngineBugFailsLoud(t *testing.T) {
	c, err := newSecp256k1Confirm(16)
	if err != nil {
		t.Fatal(err)
	}
	var key [32]byte
	copy(key[:], xOf(2))
	c.baby[key] = 5

	_, found, err := c.Resolve(xOf(2))
	if err == nil {
		t.Fatalf("poisoned confirm did not fail loud (found=%v)", found)
	}
}

func TestConfirmBadLength(t *testing.T) {
	c, err := newSecp256k1Confirm(16)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := c.Resolve(make([]byte, 31)); err == nil {
		t.Fatalf("Resolve accepted a 31-byte r; expected fail-loud")
	}
}
