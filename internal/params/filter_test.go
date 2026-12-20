package params

import "testing"

func mustParse(t *testing.T, rf RawFilter) Filter {
	t.Helper()
	f, err := ParseFilter(rf)
	if err != nil {
		t.Fatalf("ParseFilter(%+v): %v", rf, err)
	}
	return f
}

func TestParseFilter_enumsCaseInsensitive(t *testing.T) {
	f, err := ParseFilter(RawFilter{
		Curve:     "secp256k1",
		Algo:      "ECDSA",
		Type:      "Common",
		Reduction: "BKZ",
	})
	if err != nil {
		t.Fatalf("ParseFilter: unexpected error: %v", err)
	}
	if f.Curve == nil || *f.Curve != 1 {
		t.Errorf("Curve = %v, want 1", f.Curve)
	}
	if f.Algo == nil || *f.Algo != 1 {
		t.Errorf("Algo = %v, want 1", f.Algo)
	}
	if f.BiasType == nil || *f.BiasType != 2 {
		t.Errorf("BiasType = %v, want 2", f.BiasType)
	}
	if f.Reduction == nil || *f.Reduction != "bkz" {
		t.Errorf("Reduction = %v, want bkz", f.Reduction)
	}
}

func TestParseFilter_unknownEnumFails(t *testing.T) {
	for _, rf := range []RawFilter{
		{Curve: "p999"},
		{Algo: "rsa"},
		{Type: "weird"},
		{Reduction: "lattice"},
	} {
		if _, err := ParseFilter(rf); err == nil {
			t.Errorf("ParseFilter(%+v) = nil error, want error", rf)
		}
	}
}

func TestParseFilter_position(t *testing.T) {
	cases := []struct {
		name          string
		position, off string
		min, max      *int
	}{
		{"prefix", "prefix", "", ptr(1), ptr(1)},
		{"suffix", "SUFFIX", "", ptr(2), ptr(2)},
		{"offset-all", "offset", "", ptr(1001), nil},
		{"offset-exact", "offset", "64", ptr(1064), ptr(1064)},
		{"offset-range", "offset", "10..20", ptr(1010), ptr(1020)},
		{"offset-upper", "offset", "..64", ptr(1001), ptr(1064)},
		{"offset-lower", "offset", "10..", ptr(1010), nil},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			f, err := ParseFilter(RawFilter{Position: c.position, Offset: c.off})
			if err != nil {
				t.Fatalf("ParseFilter: unexpected error: %v", err)
			}
			if f.Position == nil {
				t.Fatalf("Position = nil, want {%s,%s}", fmtPtr(c.min), fmtPtr(c.max))
			}
			if !eqIntPtr(f.Position.Min, c.min) || !eqIntPtr(f.Position.Max, c.max) {
				t.Fatalf("Position = {%s,%s}, want {%s,%s}",
					fmtPtr(f.Position.Min), fmtPtr(f.Position.Max), fmtPtr(c.min), fmtPtr(c.max))
			}
		})
	}
}

func TestParseFilter_offsetRules(t *testing.T) {
	for _, rf := range []RawFilter{
		{Position: "middle"},
		{Offset: "64"},
		{Position: "prefix", Offset: "64"},
	} {
		if _, err := ParseFilter(rf); err == nil {
			t.Errorf("ParseFilter(%+v) = nil error, want error", rf)
		}
	}
}

func TestParseFilter_rangesScalarsAndID(t *testing.T) {
	tru := true
	const id = "11111111-1111-1111-1111-111111111111"
	f := mustParse(t, RawFilter{Bias: "16..32", Count: "10", Normalized: &tru, ID: id})

	if f.BiasSize == nil || !eqIntPtr(f.BiasSize.Min, ptr(16)) || !eqIntPtr(f.BiasSize.Max, ptr(32)) {
		t.Errorf("BiasSize = %+v, want {16,32}", f.BiasSize)
	}
	if f.Count == nil || !eqIntPtr(f.Count.Min, ptr(10)) || !eqIntPtr(f.Count.Max, ptr(10)) {
		t.Errorf("Count = %+v, want {10,10}", f.Count)
	}
	if f.Normalized == nil || *f.Normalized != true {
		t.Errorf("Normalized = %v, want true", f.Normalized)
	}
	if f.ID == nil || f.ID.String() != id {
		t.Errorf("ID = %v, want %s", f.ID, id)
	}
}

func TestParseFilter_badRangeOrUUIDFails(t *testing.T) {
	for _, rf := range []RawFilter{
		{Bias: "32..16"},
		{Count: "abc"},
		{ID: "nope"},
	} {
		if _, err := ParseFilter(rf); err == nil {
			t.Errorf("ParseFilter(%+v) = nil error, want error", rf)
		}
	}
}

func TestFilter_IsZero(t *testing.T) {
	if !mustParse(t, RawFilter{}).IsZero() {
		t.Error("empty RawFilter -> IsZero() = false, want true")
	}
	for _, rf := range []RawFilter{
		{Type: "common"},
		{Bias: "16..32"},
		{Position: "offset"},
		{ID: "11111111-1111-1111-1111-111111111111"},
	} {
		if mustParse(t, rf).IsZero() {
			t.Errorf("ParseFilter(%+v).IsZero() = true, want false", rf)
		}
	}
}
