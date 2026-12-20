package pgstore

import (
	"testing"

	"bn/internal/window"
)

func TestMaxWindowOrdinal(t *testing.T) {
	tests := []struct {
		name  string
		mode  window.Mode
		n     int
		count int64
		want  int64
	}{
		{"none uses the breakover n, not the whole key", window.None, 10, 1_000_000, 10},
		{"slide spans the whole history", window.Slide, 10, 1_000_000, 1_000_000},
		{"step is bounded to count (safe upper bound)", window.Step, 10, 500, 500},
		{"tile is bounded to count (safe upper bound)", window.Tile, 10, 500, 500},
		{"none with n == count", window.None, 500, 500, 500},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := maxWindowOrdinal(tc.mode, tc.n, tc.count); got != tc.want {
				t.Fatalf("maxWindowOrdinal(%v, n=%d, count=%d) = %d, want %d", tc.mode, tc.n, tc.count, got, tc.want)
			}
		})
	}
}
