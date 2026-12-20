package params

import (
	"fmt"
	"testing"
)

func ptr(n int) *int { return &n }

func eqIntPtr(a, b *int) bool {
	if a == nil || b == nil {
		return a == b
	}
	return *a == *b
}

func fmtPtr(p *int) string {
	if p == nil {
		return "nil"
	}
	return fmt.Sprintf("%d", *p)
}

func TestParseRange_validForms(t *testing.T) {
	cases := []struct {
		in       string
		min, max *int
	}{
		{"16..32", ptr(16), ptr(32)},
		{"16", ptr(16), ptr(16)},
		{"16..", ptr(16), nil},
		{"..32", nil, ptr(32)},
	}
	for _, c := range cases {
		t.Run(c.in, func(t *testing.T) {
			got, err := ParseRange(c.in)
			if err != nil {
				t.Fatalf("ParseRange(%q): unexpected error: %v", c.in, err)
			}
			if !eqIntPtr(got.Min, c.min) || !eqIntPtr(got.Max, c.max) {
				t.Fatalf("ParseRange(%q) = {Min:%s, Max:%s}, want {Min:%s, Max:%s}",
					c.in, fmtPtr(got.Min), fmtPtr(got.Max), fmtPtr(c.min), fmtPtr(c.max))
			}
		})
	}
}

func TestParseRange_rejectsMalformed(t *testing.T) {
	for _, in := range []string{
		"",
		"abc",
		"1..2..3",
		"..",
		"32..16",
	} {
		t.Run(in, func(t *testing.T) {
			if got, err := ParseRange(in); err == nil {
				t.Fatalf("ParseRange(%q) = {Min:%s, Max:%s}, nil; want error",
					in, fmtPtr(got.Min), fmtPtr(got.Max))
			}
		})
	}
}
