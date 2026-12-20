package pgstore

import (
	"reflect"
	"strings"
	"testing"

	"bn/internal/window"
)

func TestParseScheduleClasses(t *testing.T) {
	got, err := ParseScheduleClasses([]string{"zero-prefix", "common-offset", "zero-prefix"})
	if err != nil {
		t.Fatalf("ParseScheduleClasses(valid): %v", err)
	}
	want := map[targetingClassKey]bool{
		{biasType: "zero", position: "prefix"}:   true,
		{biasType: "common", position: "offset"}: true,
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("ParseScheduleClasses = %+v, want %+v (duplicate collapsed)", got, want)
	}

	bad := []struct {
		name   string
		tokens []string
		substr string
	}{
		{"empty is required", nil, "--class is required"},
		{"blank slice element", []string{""}, "bias_type-position pair"},
		{"no dash", []string{"zeroprefix"}, "bias_type-position pair"},
		{"too many parts", []string{"zero-pre-fix"}, "bias_type-position pair"},
		{"empty bias_type", []string{"-prefix"}, "bias_type-position pair"},
		{"empty position", []string{"zero-"}, "bias_type-position pair"},
		{"unknown bias_type", []string{"foo-prefix"}, "unknown bias_type"},
		{"unknown position", []string{"zero-bar"}, "unknown position"},
	}
	for _, tc := range bad {
		t.Run(tc.name, func(t *testing.T) {
			_, err := ParseScheduleClasses(tc.tokens)
			if err == nil {
				t.Fatalf("ParseScheduleClasses(%v) = nil error, want fail-loud", tc.tokens)
			}
			if !strings.Contains(err.Error(), tc.substr) {
				t.Fatalf("ParseScheduleClasses(%v) error %q, want it to contain %q", tc.tokens, err, tc.substr)
			}
		})
	}
}

func TestSetScheduleClasses_EnablementCheck(t *testing.T) {
	snap := targetingSet{
		targetingKey{"bitcoin", "zero", "prefix"}: {Mode: window.Tile},
		targetingKey{"bitcoin", "zero", "suffix"}: {Mode: window.Tile},
	}
	s := &Store{}
	s.targeting.Store(&snap)

	if err := s.SetScheduleClasses("bitcoin", map[targetingClassKey]bool{{"zero", "prefix"}: true}); err != nil {
		t.Fatalf("SetScheduleClasses(enabled): %v", err)
	}
	if !s.scheduleClasses[targetingClassKey{"zero", "prefix"}] || len(s.scheduleClasses) != 1 {
		t.Fatalf("scheduleClasses = %+v, want only {zero prefix}", s.scheduleClasses)
	}

	err := s.SetScheduleClasses("bitcoin", map[targetingClassKey]bool{{"common", "offset"}: true})
	if err == nil {
		t.Fatal("SetScheduleClasses(disabled class) = nil error, want fail-loud")
	}
	for _, substr := range []string{"not targeting-enabled", "common-offset", "zero-prefix", "zero-suffix"} {
		if !strings.Contains(err.Error(), substr) {
			t.Fatalf("error %q, want it to contain %q", err, substr)
		}
	}
	if !s.scheduleClasses[targetingClassKey{"zero", "prefix"}] || len(s.scheduleClasses) != 1 {
		t.Fatalf("a failed SetScheduleClasses overwrote the filter: %+v", s.scheduleClasses)
	}

	if err := s.SetScheduleClasses("bitcoin", nil); err == nil {
		t.Fatal("SetScheduleClasses(nil) = nil error, want fail-loud")
	} else if !strings.Contains(err.Error(), "required") {
		t.Fatalf("SetScheduleClasses(nil) error %q, want it to mention the class is required", err)
	}
}

func TestSetScheduleClasses_Pooled(t *testing.T) {
	snap := targetingSet{
		targetingKey{"srca", "zero", "prefix"}: {Mode: window.None},
		targetingKey{"srcb", "zero", "suffix"}: {Mode: window.Tile},
	}
	s := &Store{}
	s.targeting.Store(&snap)

	if err := s.SetScheduleClasses(PooledSource, map[targetingClassKey]bool{{"zero", "prefix"}: true}); err != nil {
		t.Fatalf("SetScheduleClasses(@pooled, reachable class): %v", err)
	}
	err := s.SetScheduleClasses(PooledSource, map[targetingClassKey]bool{{"common", "offset"}: true})
	if err == nil {
		t.Fatal("SetScheduleClasses(@pooled, unreachable class) = nil error, want fail-loud")
	}
	for _, substr := range []string{"not targeting-enabled", "common-offset"} {
		if !strings.Contains(err.Error(), substr) {
			t.Fatalf("@pooled unreachable error %q, want it to contain %q", err, substr)
		}
	}
}
