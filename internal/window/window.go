package window

import (
	"fmt"
	"strings"
)

type Mode string

const (
	None     Mode = "none"
	Step     Mode = "step"
	Tile     Mode = "tile"
	Slide    Mode = "slide"
	Tile2    Mode = "tile2"
	TileHalf Mode = "tilehalf"
)

var AllModes = []Mode{None, Step, Tile, Slide, Tile2, TileHalf}

func ParseMode(s string) (Mode, error) {
	for _, m := range AllModes {
		if Mode(s) == m {
			return m, nil
		}
	}
	return "", fmt.Errorf("unknown window mode %q (want %s)", s, modeList())
}

func modeList() string {
	parts := make([]string, len(AllModes))
	for i, m := range AllModes {
		parts[i] = string(m)
	}
	return strings.Join(parts, "|")
}

func ValidateTraversal(mode Mode, stride int) error {
	switch mode {
	case Step:
		if stride < 2 {
			return fmt.Errorf("window-mode step requires --stride >= 2, got %d", stride)
		}
	case None, Tile, Slide, Tile2, TileHalf:
		if stride != 0 {
			return fmt.Errorf("window-mode %s takes no --stride (got %d)", mode, stride)
		}
	default:
		return fmt.Errorf("unknown window mode %q", mode)
	}
	return nil
}

func Windows(mode Mode, count, n, stride int) ([]int, error) {
	if n < 1 {
		return nil, fmt.Errorf("window size n must be >= 1, got %d", n)
	}
	if count < n {
		return nil, fmt.Errorf("count %d is below window size %d (no window fits)", count, n)
	}
	if err := ValidateTraversal(mode, stride); err != nil {
		return nil, err
	}
	if (mode == Tile2 || mode == TileHalf) && n < 2 {
		return nil, fmt.Errorf("window mode %s requires n >= 2 (n=%d: half-offset phase would collapse onto the base tiling)", mode, n)
	}

	maxOffset := count - n

	switch mode {
	case None:
		return []int{0}, nil
	case Slide:
		offsets := make([]int, 0, maxOffset+1)
		for off := 0; off <= maxOffset; off++ {
			offsets = append(offsets, off)
		}
		return offsets, nil
	case Step:
		return strided(maxOffset, stride), nil
	case Tile:
		return strided(maxOffset, n), nil
	case TileHalf:
		return stridedFrom(phase(n), maxOffset, n), nil
	case Tile2:
		return mergeAsc(strided(maxOffset, n), stridedFrom(phase(n), maxOffset, n)), nil
	default:
		return nil, fmt.Errorf("window mode %q not implemented", mode)
	}
}

func phase(n int) int { return n / 2 }

func Admits(mode Mode, off, n, stride int) bool {
	switch mode {
	case None:
		return off == 0
	case Slide:
		return true
	case Step:
		return stride >= 2 && off%stride == 0
	case Tile:
		return off%n == 0
	case TileHalf:
		p := phase(n)
		return off >= p && (off-p)%n == 0
	case Tile2:
		p := phase(n)
		return off%n == 0 || (off >= p && (off-p)%n == 0)
	default:
		return false
	}
}

func strided(maxOffset, stride int) []int {
	return stridedFrom(0, maxOffset, stride)
}

func stridedFrom(start, maxOffset, stride int) []int {
	var offsets []int
	for off := start; off <= maxOffset; off += stride {
		offsets = append(offsets, off)
	}
	return offsets
}

func mergeAsc(a, b []int) []int {
	out := make([]int, 0, len(a)+len(b))
	i, j := 0, 0
	for i < len(a) && j < len(b) {
		switch {
		case a[i] < b[j]:
			out = append(out, a[i])
			i++
		case b[j] < a[i]:
			out = append(out, b[j])
			j++
		default:
			out = append(out, a[i])
			i++
			j++
		}
	}
	out = append(out, a[i:]...)
	out = append(out, b[j:]...)
	return out
}
