package smallbloom

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestStaleHeaderTriggersRebuild(t *testing.T) {
	path := filepath.Join(t.TempDir(), "bloom.dat")
	f1, err := Open(Params{Curve: testCurve, MaxBits: 12, FP: 1e-6, Path: path}, testLogger())
	if err != nil {
		t.Fatalf("build: %v", err)
	}
	f1.Close()
	ino1 := inodeOf(t, path)

	f2, err := Open(Params{Curve: testCurve, MaxBits: 12, FP: 1e-5, Path: path}, testLogger())
	if err != nil {
		t.Fatalf("reopen with new FP: %v", err)
	}
	defer f2.Close()
	if ino2 := inodeOf(t, path); ino2 == ino1 {
		t.Fatalf("stale header not rebuilt (inode unchanged %d)", ino1)
	}
	if !f2.MayContain(xOf(1)) {
		t.Fatalf("rebuilt filter missing k=1")
	}
}

func TestForeignFileRefused(t *testing.T) {
	path := filepath.Join(t.TempDir(), "bloom.dat")
	foreign := bytes.Repeat([]byte("not a bloom filter "), 300)
	if err := os.WriteFile(path, foreign, 0o644); err != nil {
		t.Fatal(err)
	}
	_, err := Open(Params{Curve: testCurve, MaxBits: 12, FP: 1e-6, Path: path}, testLogger())
	if err == nil {
		t.Fatalf("Open overwrote/accepted a foreign file; expected fail-loud")
	}
	if !strings.Contains(err.Error(), "non-bloom file") {
		t.Fatalf("unexpected error: %v", err)
	}
	got, _ := os.ReadFile(path)
	if !bytes.Equal(got, foreign) {
		t.Fatalf("foreign file was modified")
	}
}

func TestDeterministicBits(t *testing.T) {
	dir := t.TempDir()
	build := func(name string) []byte {
		p := Params{Curve: testCurve, MaxBits: 14, FP: 1e-6, Path: filepath.Join(dir, name)}
		f, err := Open(p, testLogger())
		if err != nil {
			t.Fatalf("build %s: %v", name, err)
		}
		f.Close()
		b, err := os.ReadFile(p.Path)
		if err != nil {
			t.Fatal(err)
		}
		return b[headerSize:]
	}
	if !bytes.Equal(build("a.dat"), build("b.dat")) {
		t.Fatalf("two builds produced different bitsets — non-deterministic")
	}
}

func TestRangeBoundary(t *testing.T) {
	path := filepath.Join(t.TempDir(), "bloom.dat")
	const maxBits = 14
	f, err := Open(Params{Curve: testCurve, MaxBits: maxBits, FP: 1e-6, Path: path}, testLogger())
	if err != nil {
		t.Fatalf("build: %v", err)
	}
	defer f.Close()
	if !f.MayContain(xOf((1 << maxBits) - 1)) {
		t.Fatalf("top in-range k=2^%d-1 absent", maxBits)
	}
	if f.MayContain(xOf(1 << maxBits)) {
		t.Fatalf("out-of-range k=2^%d present (FP or off-by-one)", maxBits)
	}
}
