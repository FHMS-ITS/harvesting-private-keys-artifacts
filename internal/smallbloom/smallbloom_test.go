package smallbloom

import (
	"io"
	"log/slog"
	"math/big"
	"path/filepath"
	"testing"

	"bn/internal/curve"
)

func testLogger() *slog.Logger { return slog.New(slog.NewTextHandler(io.Discard, nil)) }

var testCurve = int16(curve.Secp256k1)

func xOf(k int) []byte {
	p := curve.Secp256k1.ScalarMulGenerator(big.NewInt(int64(k)))
	b := make([]byte, 32)
	p.X.FillBytes(b)
	return b
}

func TestOpenBuildsAndProbes(t *testing.T) {
	p := Params{Curve: testCurve, MaxBits: 12, FP: 1e-6, Path: filepath.Join(t.TempDir(), "bloom.dat")}
	f, err := Open(p, testLogger())
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer f.Close()

	n := (1 << 12) - 1
	for k := 1; k <= n; k++ {
		if !f.MayContain(xOf(k)) {
			t.Fatalf("k=%d: seeded r absent from filter (false negative — impossible for a bloom)", k)
		}
	}
	if f.MayContain(xOf(1 << 20)) {
		t.Fatalf("out-of-range k=2^20 flagged present (false positive at 1e-6, or a build bug)")
	}
}
