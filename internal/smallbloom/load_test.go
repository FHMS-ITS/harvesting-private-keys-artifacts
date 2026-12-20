package smallbloom

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestOpenExistingLoadsBuiltFilterAndSkipsAbsent(t *testing.T) {
	path := filepath.Join(t.TempDir(), "bloom.dat")
	p := Params{Curve: testCurve, MaxBits: 12, FP: 1e-6, Path: path}

	if _, err := OpenExisting(p, testLogger()); !errors.Is(err, ErrNotBuilt) {
		t.Fatalf("OpenExisting on an absent file = %v, want ErrNotBuilt", err)
	}
	if _, statErr := os.Stat(path); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("OpenExisting created a file; it must be load-only (never build)")
	}

	f, err := Open(p, testLogger())
	if err != nil {
		t.Fatalf("Open build: %v", err)
	}
	f.Close()

	f2, err := OpenExisting(p, testLogger())
	if err != nil {
		t.Fatalf("OpenExisting on a built file: %v", err)
	}
	defer f2.Close()
	if !f2.MayContain(xOf(1)) {
		t.Fatalf("loaded filter missing k=1")
	}
}

func TestOpenExistingStaleFailsLoud(t *testing.T) {
	path := filepath.Join(t.TempDir(), "bloom.dat")
	f, err := Open(Params{Curve: testCurve, MaxBits: 12, FP: 1e-6, Path: path}, testLogger())
	if err != nil {
		t.Fatal(err)
	}
	f.Close()
	if _, err := OpenExisting(Params{Curve: testCurve, MaxBits: 12, FP: 1e-5, Path: path}, testLogger()); err == nil {
		t.Fatalf("OpenExisting accepted a param-mismatched file; expected fail-loud")
	}
}
