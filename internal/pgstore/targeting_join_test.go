package pgstore

import (
	"testing"

	"bn/internal/window"
)

func TestJoinPooledMode_NoneAbsorbedByTile(t *testing.T) {
	got, ok := joinPooledMode([]WindowPlan{
		{Mode: window.None},
		{Mode: window.Tile},
	})
	if !ok {
		t.Fatalf("joinPooledMode({none,tile}) = _, false; want enabled")
	}
	if got.Mode != window.Tile || got.Stride != 0 {
		t.Fatalf("joinPooledMode({none,tile}) = %+v; want {tile 0}", got)
	}
}

func TestPooledWindowPlan_UnionOverConstituents(t *testing.T) {
	snap := targetingSet{
		targetingKey{"src-none", "zero", "prefix"}: {Mode: window.None},
		targetingKey{"src-tile", "zero", "prefix"}: {Mode: window.Tile},
	}
	constituents := []string{"src-disabled", "src-none", "src-tile"}
	got, ok := pooledWindowPlan(constituents, snap, "zero", "prefix")
	if !ok {
		t.Fatalf("pooledWindowPlan = _, false; want enabled")
	}
	if got.Mode != window.Tile {
		t.Fatalf("pooledWindowPlan = %+v; want tile", got)
	}
}

func TestPooledWindowPlan_NoConstituentEnablesClass(t *testing.T) {
	snap := targetingSet{
		targetingKey{"src-a", "zero", "prefix"}: {Mode: window.Slide},
	}
	if _, ok := pooledWindowPlan([]string{"src-a"}, snap, "common", "suffix"); ok {
		t.Fatalf("pooledWindowPlan(unenabled class) = _, true; want disabled")
	}
}

func TestJoinPooledMode_Table(t *testing.T) {
	step := func(s int) WindowPlan { return WindowPlan{Mode: window.Step, Stride: s} }
	cases := []struct {
		name   string
		in     []WindowPlan
		want   WindowPlan
		wantOK bool
	}{
		{"empty is disabled", nil, WindowPlan{}, false},
		{"all none is none", []WindowPlan{{Mode: window.None}, {Mode: window.None}}, WindowPlan{Mode: window.None}, true},
		{"single none is none", []WindowPlan{{Mode: window.None}}, WindowPlan{Mode: window.None}, true},
		{"single tile wins", []WindowPlan{{Mode: window.Tile}}, WindowPlan{Mode: window.Tile}, true},
		{"repeated tile stays tile", []WindowPlan{{Mode: window.Tile}, {Mode: window.Tile}}, WindowPlan{Mode: window.Tile}, true},
		{"none absorbed by step", []WindowPlan{step(3), {Mode: window.None}}, step(3), true},
		{"same step stride stays", []WindowPlan{step(3), step(3)}, step(3), true},
		{"differing step strides collapse to slide", []WindowPlan{step(3), step(5)}, WindowPlan{Mode: window.Slide}, true},
		{"tile vs slide collapses to slide", []WindowPlan{{Mode: window.Tile}, {Mode: window.Slide}}, WindowPlan{Mode: window.Slide}, true},
		{"step vs tile collapses to slide", []WindowPlan{step(3), {Mode: window.Tile}}, WindowPlan{Mode: window.Slide}, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, ok := joinPooledMode(tc.in)
			if ok != tc.wantOK || got != tc.want {
				t.Fatalf("joinPooledMode(%+v) = %+v, %v; want %+v, %v", tc.in, got, ok, tc.want, tc.wantOK)
			}
		})
	}
}
