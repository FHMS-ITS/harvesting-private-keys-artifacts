package smallbloom

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"bn/internal/curve"
	v1 "bn/schemas/gen/go/biased_nonces/v1"
)

func TestUnsupportedCurveFailsLoud(t *testing.T) {
	_, err := Open(Params{
		Curve: int16(curve.BrainpoolP256r1), MaxBits: 12, FP: 1e-6,
		Path: filepath.Join(t.TempDir(), "bloom.dat"),
	}, testLogger())
	if err == nil || !strings.Contains(err.Error(), "not supported") {
		t.Fatalf("Open of an unsupported curve = %v, want a 'not supported' error", err)
	}
}

func TestSupportedCurvesMatchOpsFor(t *testing.T) {
	names := map[string]bool{}
	for _, sc := range SupportedCurves() {
		if !SupportsCurve(sc.Curve) {
			t.Errorf("SupportedCurves lists curve %d but opsFor does not support it", sc.Curve)
		}
		if sc.Name == "" || names[sc.Name] {
			t.Errorf("SupportedCurves has an empty or duplicate filename %q for curve %d", sc.Name, sc.Curve)
		}
		names[sc.Name] = true
	}
	for c := int16(1); c <= 16; c++ {
		if !SupportsCurve(c) {
			continue
		}
		found := false
		for _, sc := range SupportedCurves() {
			if sc.Curve == c {
				found = true
			}
		}
		if !found {
			t.Errorf("curve %d is SupportsCurve but absent from SupportedCurves()", c)
		}
	}
}

func TestWrongCurveFileRefused(t *testing.T) {
	path := filepath.Join(t.TempDir(), "bloom.dat")
	f, err := Open(Params{Curve: testCurve, MaxBits: 12, FP: 1e-6, Path: path}, testLogger())
	if err != nil {
		t.Fatalf("build: %v", err)
	}
	f.Close()

	fh, err := os.OpenFile(path, os.O_RDWR, 0)
	if err != nil {
		t.Fatal(err)
	}
	other := byte(v1.Curve_CURVE_SECP256R1)
	if _, err := fh.WriteAt([]byte{other, 0}, 14); err != nil {
		t.Fatal(err)
	}
	fh.Close()

	_, err = Open(Params{Curve: testCurve, MaxBits: 12, FP: 1e-6, Path: path}, testLogger())
	if err == nil || !strings.Contains(err.Error(), "different curve") {
		t.Fatalf("reopen of a wrong-curve file = %v, want a 'different curve' fail-loud", err)
	}
}
