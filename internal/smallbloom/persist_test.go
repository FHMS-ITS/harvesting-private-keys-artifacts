package smallbloom

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

func inodeOf(t *testing.T, path string) uint64 {
	t.Helper()
	fi, err := os.Stat(path)
	if err != nil {
		t.Fatalf("stat %s: %v", path, err)
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		t.Fatalf("stat %s: no syscall.Stat_t", path)
	}
	return st.Ino
}

func TestReopenLoadsWithoutRebuild(t *testing.T) {
	path := filepath.Join(t.TempDir(), "bloom.dat")
	p := Params{Curve: testCurve, MaxBits: 12, FP: 1e-6, Path: path}

	f1, err := Open(p, testLogger())
	if err != nil {
		t.Fatalf("first Open (build): %v", err)
	}
	f1.Close()
	ino1 := inodeOf(t, path)

	f2, err := Open(p, testLogger())
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	defer f2.Close()

	if ino2 := inodeOf(t, path); ino2 != ino1 {
		t.Fatalf("reopen rebuilt (inode %d -> %d); expected load-from-file", ino1, ino2)
	}
	for k := 1; k <= (1<<12)-1; k++ {
		if !f2.MayContain(xOf(k)) {
			t.Fatalf("k=%d absent after reload — loaded bitset differs from built", k)
		}
	}
}
