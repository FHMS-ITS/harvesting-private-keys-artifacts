package smallbloom

import (
	"math/big"
	"path/filepath"
	"testing"

	"bn/internal/curve"
)

func xOfCurve(c curve.Curve, k int) []byte {
	p := c.ScalarMulGenerator(big.NewInt(int64(k)))
	b := make([]byte, c.FieldBytes())
	p.X.FillBytes(b)
	return b
}

func TestOpenBuildsAndProbesP256(t *testing.T) {
	c := curve.Secp256r1
	p := Params{Curve: int16(c), MaxBits: 12, FP: 1e-6, Path: filepath.Join(t.TempDir(), "bloom.dat")}
	f, err := Open(p, testLogger())
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer f.Close()

	n := (1 << 12) - 1
	for k := 1; k <= n; k++ {
		if !f.MayContain(xOfCurve(c, k)) {
			t.Fatalf("k=%d: seeded r absent from filter (false negative — impossible for a bloom)", k)
		}
	}
	if f.MayContain(xOfCurve(c, 1<<20)) {
		t.Fatalf("out-of-range k=2^20 flagged present (false positive at 1e-6, or a build bug)")
	}
}

func TestWeierstrassConfirmRoundTrips(t *testing.T) {
	for _, c := range []curve.Curve{curve.Secp256r1, curve.Secp384r1, curve.Secp521r1} {
		const maxBits = 16
		conf, err := newWeierstrassConfirm(c, maxBits)
		if err != nil {
			t.Fatalf("curve %d: newWeierstrassConfirm: %v", c, err)
		}
		const m = 1 << 8
		edges := []int{1, 2, 3, m - 1, m, m + 1, 2 * m, 3 * m, 12345, (1 << maxBits) - 1, (1 << maxBits) - m}
		var even, odd int
		for _, k := range edges {
			if c.ScalarMulGenerator(big.NewInt(int64(k))).Y.Bit(0) == 0 {
				even++
			} else {
				odd++
			}
			got, found, err := conf.Resolve(xOfCurve(c, k))
			if err != nil {
				t.Fatalf("curve %d k=%d: Resolve errored (engine bug?): %v", c, k, err)
			}
			if !found || got != uint64(k) {
				t.Fatalf("curve %d k=%d: Resolve gave (%d, %v) — WRONG", c, k, got, found)
			}
		}
		if even == 0 || odd == 0 {
			t.Fatalf("curve %d: test did not exercise both parities (even=%d odd=%d)", c, even, odd)
		}

		if k, found, err := conf.Resolve(xOfCurve(c, (1<<maxBits)+7777)); err != nil || found {
			t.Fatalf("curve %d: on-curve FP resolved to (%d, %v, %v) — must be a clean non-match", c, k, found, err)
		}
		off := make([]byte, c.FieldBytes())
		for i := range off {
			off[i] = byte(i*31 + 7)
		}
		if k, found, err := conf.Resolve(off); err != nil || found {
			t.Fatalf("curve %d: off-curve FP resolved to (%d, %v, %v) — must be a clean non-match", c, k, found, err)
		}
	}
}

func TestWeierstrassConfirmEngineBugFailsLoud(t *testing.T) {
	c := curve.Secp256r1
	conf, err := newWeierstrassConfirm(c, 16)
	if err != nil {
		t.Fatal(err)
	}
	conf.baby[string(fixedX(c.ScalarMulGenerator(big.NewInt(2)).X, conf.flen))] = 5
	if _, found, err := conf.Resolve(xOfCurve(c, 2)); err == nil {
		t.Fatalf("poisoned confirm did not fail loud (found=%v)", found)
	}
}

func TestWeierstrassConfirmBadLength(t *testing.T) {
	conf, err := newWeierstrassConfirm(curve.Secp256r1, 16)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := conf.Resolve(make([]byte, 31)); err == nil {
		t.Fatalf("Resolve accepted a 31-byte r; expected fail-loud")
	}
}

func TestWeierstrassConfirmDerivedRange(t *testing.T) {
	const maxBits = 12
	conf, err := newWeierstrassConfirm(curve.Secp384r1, maxBits)
	if err != nil {
		t.Fatal(err)
	}
	for _, k := range []int{1, 63, 64, 65, (1 << maxBits) - 1} {
		got, found, err := conf.Resolve(xOfCurve(curve.Secp384r1, k))
		if err != nil || !found || got != uint64(k) {
			t.Fatalf("k=%d: Resolve gave (%d, %v, %v)", k, got, found, err)
		}
	}
	if k, found, _ := conf.Resolve(xOfCurve(curve.Secp384r1, 1<<maxBits)); found {
		t.Fatalf("k=2^%d out of range but resolved to %d", maxBits, k)
	}
}
