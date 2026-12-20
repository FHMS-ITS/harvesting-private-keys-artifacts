package smallbloom

import (
	"math/big"
	"path/filepath"
	"testing"

	"bn/internal/curve"
	"bn/internal/eddsa"
)

func encOfCurve(c eddsa.Curve, k int) []byte {
	return c.ScalarMulBaseEncoded(big.NewInt(int64(k)))
}

func TestOpenBuildsAndProbesEd25519(t *testing.T) {
	c := eddsa.Ed25519
	p := Params{Curve: int16(c), MaxBits: 12, FP: 1e-6, Path: filepath.Join(t.TempDir(), "bloom.dat")}
	f, err := Open(p, testLogger())
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer f.Close()

	n := (1 << 12) - 1
	for k := 1; k <= n; k++ {
		if !f.MayContain(encOfCurve(c, k)) {
			t.Fatalf("k=%d: seeded r absent from filter (false negative — impossible for a bloom)", k)
		}
	}
	if f.MayContain(encOfCurve(c, 1<<20)) {
		t.Fatalf("out-of-range k=2^20 flagged present (false positive at 1e-6, or a build bug)")
	}
}

func TestOpenBuildsAndProbesEd448(t *testing.T) {
	c := eddsa.Ed448
	p := Params{Curve: int16(c), MaxBits: 12, FP: 1e-6, Path: filepath.Join(t.TempDir(), "bloom.dat")}
	f, err := Open(p, testLogger())
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer f.Close()

	n := (1 << 12) - 1
	for k := 1; k <= n; k++ {
		if !f.MayContain(encOfCurve(c, k)) {
			t.Fatalf("k=%d: seeded r absent from filter (false negative — impossible for a bloom)", k)
		}
	}
	if f.MayContain(encOfCurve(c, 1<<20)) {
		t.Fatalf("out-of-range k=2^20 flagged present (false positive at 1e-6, or a build bug)")
	}
}

func TestEd25519ConfirmRoundTrips(t *testing.T) {
	const maxBits = 16
	conf, err := newEd25519Confirm(maxBits)
	if err != nil {
		t.Fatalf("newEd25519Confirm: %v", err)
	}
	const m = 1 << 8
	for _, k := range []int{1, 2, 3, m - 1, m, m + 1, 2 * m, 3 * m, 12345, (1 << maxBits) - 1, (1 << maxBits) - m} {
		got, found, err := conf.Resolve(encOfCurve(eddsa.Ed25519, k))
		if err != nil {
			t.Fatalf("k=%d: Resolve errored (engine bug?): %v", k, err)
		}
		if !found || got != uint64(k) {
			t.Fatalf("k=%d: Resolve gave (%d, %v) — WRONG", k, got, found)
		}
	}

	if k, found, err := conf.Resolve(encOfCurve(eddsa.Ed25519, (1<<maxBits)+7777)); err != nil || found {
		t.Fatalf("on-curve FP resolved to (%d, %v, %v) — must be a clean non-match", k, found, err)
	}
	bad := make([]byte, 32)
	for i := range bad {
		bad[i] = 0xff
	}
	if k, found, err := conf.Resolve(bad); err != nil || found {
		t.Fatalf("invalid-point FP resolved to (%d, %v, %v) — must be a clean non-match", k, found, err)
	}
	if _, _, err := conf.Resolve(make([]byte, 31)); err == nil {
		t.Fatalf("Resolve accepted a 31-byte r; expected fail-loud")
	}
}

func TestEd25519ConfirmResolvesNearOrderNonce(t *testing.T) {
	const maxBits = 16
	conf, err := newEd25519Confirm(maxBits)
	if err != nil {
		t.Fatalf("newEd25519Confirm: %v", err)
	}
	L := eddsa.Ed25519.Order()
	for _, j := range []int{1, 2, 3, 12345, (1 << maxBits) - 1} {
		nearOrder := new(big.Int).Sub(L, big.NewInt(int64(j)))
		r := eddsa.Ed25519.ScalarMulBaseEncoded(nearOrder)
		got, found, err := conf.Resolve(r)
		if err != nil {
			t.Fatalf("j=%d: Resolve errored: %v", j, err)
		}
		if !found || got != uint64(j) {
			t.Fatalf("j=%d: Resolve gave (%d, %v), want (%d, true) — near-order nonce not caught", j, got, found, j)
		}
	}
}

func TestEd448ConfirmRoundTrips(t *testing.T) {
	const maxBits = 16
	conf, err := newEd448Confirm(maxBits)
	if err != nil {
		t.Fatalf("newEd448Confirm: %v", err)
	}
	const m = 1 << 8
	for _, k := range []int{1, 2, 3, m - 1, m, m + 1, 2 * m, 3 * m, 12345, (1 << maxBits) - 1, (1 << maxBits) - m} {
		got, found, err := conf.Resolve(encOfCurve(eddsa.Ed448, k))
		if err != nil {
			t.Fatalf("k=%d: Resolve errored (engine bug?): %v", k, err)
		}
		if !found || got != uint64(k) {
			t.Fatalf("k=%d: Resolve gave (%d, %v) — WRONG", k, got, found)
		}
	}
	if k, found, err := conf.Resolve(encOfCurve(eddsa.Ed448, (1<<maxBits)+7777)); err != nil || found {
		t.Fatalf("on-curve FP resolved to (%d, %v, %v) — must be a clean non-match", k, found, err)
	}
	bad := make([]byte, 57)
	for i := range bad {
		bad[i] = 0xff
	}
	if k, found, err := conf.Resolve(bad); err != nil || found {
		t.Fatalf("invalid-point FP resolved to (%d, %v, %v) — must be a clean non-match", k, found, err)
	}
	if _, _, err := conf.Resolve(make([]byte, 56)); err == nil {
		t.Fatalf("Resolve accepted a 56-byte r; expected fail-loud")
	}
}

func TestMayContainTwoSidedCatchesNearOrderEdDSA(t *testing.T) {
	for _, c := range []eddsa.Curve{eddsa.Ed25519, eddsa.Ed448} {
		p := Params{Curve: int16(c), MaxBits: 12, FP: 1e-6, Path: filepath.Join(t.TempDir(), "bloom.dat")}
		f, err := Open(p, testLogger())
		if err != nil {
			t.Fatalf("curve %d: Open: %v", c, err)
		}
		L := c.Order()
		for _, j := range []int{1, 2, 3, (1 << 12) - 1} {
			r := c.ScalarMulBaseEncoded(new(big.Int).Sub(L, big.NewInt(int64(j))))
			if f.MayContain(r) {
				t.Fatalf("curve %d j=%d: direct probe unexpectedly hit the near-order encoding", c, j)
			}
			if !f.MayContainTwoSided(r) {
				t.Fatalf("curve %d j=%d: two-sided probe missed the near-order nonce (twin flip broken)", c, j)
			}
		}
		f.Close()
	}
}

func TestMayContainTwoSidedWeierstrassNoTwin(t *testing.T) {
	c := curve.Secp256k1
	p := Params{Curve: int16(c), MaxBits: 12, FP: 1e-6, Path: filepath.Join(t.TempDir(), "bloom.dat")}
	f, err := Open(p, testLogger())
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer f.Close()
	xOf := func(k int) []byte {
		pt := c.ScalarMulGenerator(big.NewInt(int64(k)))
		return fixedX(pt.X, c.FieldBytes())
	}
	for _, k := range []int{1, 2, 7, (1 << 12) - 1} {
		if !f.MayContainTwoSided(xOf(k)) {
			t.Fatalf("k=%d: seeded x absent from two-sided probe (false negative)", k)
		}
	}
	if f.MayContainTwoSided(xOf(1 << 20)) {
		t.Fatalf("out-of-range k=2^20 flagged present by two-sided probe (FP or twin bug)")
	}
}

func TestEd448ConfirmResolvesNearOrderNonce(t *testing.T) {
	const maxBits = 16
	conf, err := newEd448Confirm(maxBits)
	if err != nil {
		t.Fatalf("newEd448Confirm: %v", err)
	}
	L := eddsa.Ed448.Order()
	for _, j := range []int{1, 2, 3, 12345, (1 << maxBits) - 1} {
		nearOrder := new(big.Int).Sub(L, big.NewInt(int64(j)))
		r := eddsa.Ed448.ScalarMulBaseEncoded(nearOrder)
		got, found, err := conf.Resolve(r)
		if err != nil {
			t.Fatalf("j=%d: Resolve errored: %v", j, err)
		}
		if !found || got != uint64(j) {
			t.Fatalf("j=%d: Resolve gave (%d, %v), want (%d, true) — near-order nonce not caught", j, got, found, j)
		}
	}
}
