package params

import (
	"fmt"
	"strconv"
	"strings"
)

type Range struct {
	Min *int
	Max *int
}

func ParseRange(s string) (Range, error) {
	if lo, hi, isRange := strings.Cut(s, ".."); isRange {
		var r Range
		if lo != "" {
			n, err := strconv.Atoi(lo)
			if err != nil {
				return Range{}, fmt.Errorf("range %q: lower bound %q is not an integer", s, lo)
			}
			r.Min = &n
		}
		if hi != "" {
			n, err := strconv.Atoi(hi)
			if err != nil {
				return Range{}, fmt.Errorf("range %q: upper bound %q is not an integer", s, hi)
			}
			r.Max = &n
		}
		if r.Min == nil && r.Max == nil {
			return Range{}, fmt.Errorf("range %q: needs at least one bound", s)
		}
		if r.Min != nil && r.Max != nil && *r.Min > *r.Max {
			return Range{}, fmt.Errorf("range %q: lower bound %d exceeds upper bound %d", s, *r.Min, *r.Max)
		}
		return r, nil
	}
	n, err := strconv.Atoi(s)
	if err != nil {
		return Range{}, fmt.Errorf("range %q: not an integer", s)
	}
	return Range{Min: &n, Max: &n}, nil
}
