package smallbloom

import (
	"slices"
	"testing"

	bloom "github.com/bits-and-blooms/bloom/v3"
)

func TestConcurrentBuildBitIdenticalToSerial(t *testing.T) {
	p := Params{Curve: testCurve, MaxBits: 16, FP: 1e-6, Path: "unused"}
	want, wordCount, ops, err := p.resolve()
	if err != nil {
		t.Fatalf("resolve: %v", err)
	}
	m, k := want.m, uint(want.k)

	ref := make([]uint64, wordCount)
	refBF := bloom.FromWithM(ref, uint(m), k)
	if err := ops.walkSegment(1, want.elements+1, func(r []byte) error {
		refBF.Add(r)
		return nil
	}); err != nil {
		t.Fatalf("serial walk: %v", err)
	}

	got := make([]uint64, wordCount)
	if err := buildConcurrent(got, m, k, ops, want.elements); err != nil {
		t.Fatalf("buildConcurrent: %v", err)
	}

	if !slices.Equal(ref, got) {
		diff := 0
		for i := range ref {
			if ref[i] != got[i] {
				diff++
			}
		}
		t.Fatalf("concurrent build not bit-identical to serial: %d/%d words differ", diff, len(ref))
	}
}
