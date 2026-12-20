package window

import (
	"reflect"
	"sort"
	"testing"
)

func TestWindowsNone(t *testing.T) {
	for _, tc := range []struct{ count, n int }{{3, 3}, {10, 3}, {100, 7}} {
		got, err := Windows(None, tc.count, tc.n, 0)
		if err != nil {
			t.Fatalf("None(count=%d,n=%d): %v", tc.count, tc.n, err)
		}
		if !reflect.DeepEqual(got, []int{0}) {
			t.Errorf("None(count=%d,n=%d) = %v, want [0]", tc.count, tc.n, got)
		}
	}
}

func TestWindowsSlide(t *testing.T) {
	got, err := Windows(Slide, 10, 3, 0)
	if err != nil {
		t.Fatal(err)
	}
	want := []int{0, 1, 2, 3, 4, 5, 6, 7}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("Slide(10,3) = %v, want %v", got, want)
	}
}

func TestWindowsStep(t *testing.T) {
	got, err := Windows(Step, 10, 3, 4)
	if err != nil {
		t.Fatal(err)
	}
	want := []int{0, 4}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("Step(10,3,stride=4) = %v, want %v", got, want)
	}
}

func TestWindowsTileDisjoint(t *testing.T) {
	got, err := Windows(Tile, 10, 3, 0)
	if err != nil {
		t.Fatal(err)
	}
	want := []int{0, 3, 6}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("Tile(10,3) = %v, want %v", got, want)
	}
	for i := 1; i < len(got); i++ {
		if got[i]-got[i-1] != 3 {
			t.Errorf("tiles not disjoint at %d: gap %d != n", i, got[i]-got[i-1])
		}
	}
}

func TestWindowsTileExactMultiple(t *testing.T) {
	got, err := Windows(Tile, 9, 3, 0)
	if err != nil {
		t.Fatal(err)
	}
	want := []int{0, 3, 6}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("Tile(9,3) = %v, want %v", got, want)
	}
}

func TestWindowsCountEqualsN(t *testing.T) {
	for _, m := range []Mode{None, Step, Tile, Slide} {
		stride := 0
		if m == Step {
			stride = 2
		}
		got, err := Windows(m, 5, 5, stride)
		if err != nil {
			t.Fatalf("%s(5,5): %v", m, err)
		}
		if !reflect.DeepEqual(got, []int{0}) {
			t.Errorf("%s(5,5) = %v, want [0]", m, got)
		}
	}
}

func TestWindowsCountBelowN(t *testing.T) {
	_, err := Windows(Slide, 2, 3, 0)
	if err == nil {
		t.Error("count < n must error (no window fits)")
	}
}

func TestWindowsStepStrideValidation(t *testing.T) {
	for _, stride := range []int{0, 1} {
		if _, err := Windows(Step, 10, 3, stride); err == nil {
			t.Errorf("Step with stride=%d must error (stride >= 2 required)", stride)
		}
	}
}

func TestWindowsNonStepRejectsStride(t *testing.T) {
	for _, m := range []Mode{None, Tile, Slide, Tile2, TileHalf} {
		if _, err := Windows(m, 10, 3, 2); err == nil {
			t.Errorf("%s with a non-zero stride must error", m)
		}
	}
}

func TestValidateTraversal(t *testing.T) {
	cases := []struct {
		mode    Mode
		stride  int
		wantErr bool
	}{
		{None, 0, false},
		{Slide, 0, false},
		{Tile, 0, false},
		{Step, 2, false},
		{Step, 0, true},
		{Step, 1, true},
		{Slide, 2, true},
		{Tile, 3, true},
		{None, 1, true},
	}
	for _, c := range cases {
		err := ValidateTraversal(c.mode, c.stride)
		if (err != nil) != c.wantErr {
			t.Errorf("ValidateTraversal(%s,%d) err=%v, wantErr=%v", c.mode, c.stride, err, c.wantErr)
		}
	}
}

func TestParseMode(t *testing.T) {
	for _, m := range AllModes {
		got, err := ParseMode(string(m))
		if err != nil || got != m {
			t.Errorf("ParseMode(%q) = %v, %v; want %v, nil", m, got, err, m)
		}
	}
	if _, err := ParseMode("spread"); err == nil {
		t.Error("ParseMode(spread) must error (retired)")
	}
	if _, err := ParseMode(""); err == nil {
		t.Error("ParseMode(empty) must error")
	}
}

func TestPlanWindows(t *testing.T) {
	plan, err := PlanWindows(Slide, 6, 2, 0)
	if err != nil {
		t.Fatal(err)
	}
	wantOff := []uint32{0, 1, 2, 3, 4}
	if !reflect.DeepEqual(plan.Offsets, wantOff) {
		t.Errorf("offsets = %v, want %v", plan.Offsets, wantOff)
	}
	if plan.PrefixLen != 6 {
		t.Errorf("PrefixLen = %d, want 6", plan.PrefixLen)
	}
}

func TestPlanWindowsUnderFetch(t *testing.T) {
	tile, err := PlanWindows(Tile, 10, 3, 0)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(tile.Offsets, []uint32{0, 3, 6}) {
		t.Errorf("tile offsets = %v, want [0 3 6]", tile.Offsets)
	}
	if tile.PrefixLen != 9 {
		t.Errorf("tile PrefixLen = %d, want 9 (under-fetch, not count=10)", tile.PrefixLen)
	}
	step, err := PlanWindows(Step, 10, 3, 4)
	if err != nil {
		t.Fatal(err)
	}
	if step.PrefixLen != 7 {
		t.Errorf("step PrefixLen = %d, want 7", step.PrefixLen)
	}
}

func TestPlanWindowsPropagatesError(t *testing.T) {
	if _, err := PlanWindows(Slide, 2, 3, 0); err == nil {
		t.Error("PlanWindows must propagate the count<n error")
	}
	if _, err := PlanWindows(Step, 10, 3, 1); err == nil {
		t.Error("PlanWindows must propagate the bad-stride error")
	}
}

func TestWindowsInvalidN(t *testing.T) {
	if _, err := Windows(Slide, 10, 0, 0); err == nil {
		t.Error("n < 1 must error")
	}
}

func TestParseModeRejectsBudget(t *testing.T) {
	if _, err := ParseMode("budget"); err == nil {
		t.Error("ParseMode(budget) must error (retired term)")
	}
}

func TestAdmitsMatchesWindows(t *testing.T) {
	strideSets := map[Mode][]int{Step: {2, 3, 5}}
	for _, mode := range AllModes {
		strides := strideSets[mode]
		if len(strides) == 0 {
			strides = []int{0}
		}
		for _, stride := range strides {
			for _, count := range []int{3, 6, 7, 12, 20} {
				for n := 2; n <= 5; n++ {
					if count < n {
						continue
					}
					offs, err := Windows(mode, count, n, stride)
					if err != nil {
						t.Fatalf("%s(count=%d,n=%d,stride=%d): %v", mode, count, n, stride, err)
					}
					inSet := map[int]bool{}
					for _, o := range offs {
						inSet[o] = true
					}
					maxOffset := count - n
					for off := 0; off <= maxOffset; off++ {
						if Admits(mode, off, n, stride) != inSet[off] {
							t.Errorf("%s(n=%d,stride=%d): Admits(off=%d)=%v but Windows membership=%v",
								mode, n, stride, off, Admits(mode, off, n, stride), inSet[off])
						}
					}
				}
			}
		}
	}
}

func TestAllModesHandled(t *testing.T) {
	for _, mode := range AllModes {
		stride := 0
		if mode == Step {
			stride = 2
		}
		if _, err := Windows(mode, 20, 4, stride); err != nil {
			t.Errorf("Windows(%s, 20, 4, %d) errored for a valid cell — missing a Windows arm? %v", mode, stride, err)
		}
		if m, err := ParseMode(string(mode)); err != nil || m != mode {
			t.Errorf("ParseMode(%q) = %v, %v; AllModes entry must round-trip", mode, m, err)
		}
	}
}

func TestWindowsTile2AndTileHalf(t *testing.T) {
	tile, err := Windows(Tile, 20, 4, 0)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(tile, []int{0, 4, 8, 12, 16}) {
		t.Errorf("Tile(20,4) = %v", tile)
	}
	half, err := Windows(TileHalf, 20, 4, 0)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(half, []int{2, 6, 10, 14}) {
		t.Errorf("TileHalf(20,4) = %v, want [2 6 10 14]", half)
	}
	two, err := Windows(Tile2, 20, 4, 0)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(two, []int{0, 2, 4, 6, 8, 10, 12, 14, 16}) {
		t.Errorf("Tile2(20,4) = %v", two)
	}

	half5, err := Windows(TileHalf, 20, 5, 0)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(half5, []int{2, 7, 12}) {
		t.Errorf("TileHalf(20,5) = %v, want [2 7 12]", half5)
	}
	two5, err := Windows(Tile2, 20, 5, 0)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(two5, []int{0, 2, 5, 7, 10, 12, 15}) {
		t.Errorf("Tile2(20,5) = %v", two5)
	}
}

func TestTile2IsDisjointUnionOfTileAndTileHalf(t *testing.T) {
	for n := 2; n <= 7; n++ {
		for count := n; count <= 30; count++ {
			tile, err := Windows(Tile, count, n, 0)
			if err != nil {
				t.Fatalf("Tile(%d,%d): %v", count, n, err)
			}
			half, err := Windows(TileHalf, count, n, 0)
			if err != nil {
				t.Fatalf("TileHalf(%d,%d): %v", count, n, err)
			}
			two, err := Windows(Tile2, count, n, 0)
			if err != nil {
				t.Fatalf("Tile2(%d,%d): %v", count, n, err)
			}
			inTile := map[int]bool{}
			for _, o := range tile {
				inTile[o] = true
			}
			for _, o := range half {
				if inTile[o] {
					t.Errorf("n=%d count=%d: tile∩tilehalf nonempty at offset %d", n, count, o)
				}
			}
			want := append(append([]int{}, tile...), half...)
			sort.Ints(want)
			if !reflect.DeepEqual(want, two) {
				t.Errorf("n=%d count=%d: tile⊎tilehalf=%v != tile2=%v", n, count, want, two)
			}
		}
	}
}

func TestWindowsTile2TileHalfRejectN1(t *testing.T) {
	for _, m := range []Mode{Tile2, TileHalf} {
		if _, err := Windows(m, 10, 1, 0); err == nil {
			t.Errorf("%s with n=1 must error (half-offset collapse)", m)
		}
	}
}

func TestWindowsTileHalfEmptyForShortKey(t *testing.T) {
	got, err := Windows(TileHalf, 5, 4, 0)
	if err != nil {
		t.Fatalf("TileHalf(5,4) must not error (count>=n): %v", err)
	}
	if len(got) != 0 {
		t.Errorf("TileHalf(5,4) = %v, want empty", got)
	}
	two, err := Windows(Tile2, 5, 4, 0)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(two, []int{0}) {
		t.Errorf("Tile2(5,4) = %v, want [0]", two)
	}
}

func TestPlanWindowsTileHalfEmpty(t *testing.T) {
	plan, err := PlanWindows(TileHalf, 5, 4, 0)
	if err != nil {
		t.Fatalf("PlanWindows(TileHalf,5,4): %v", err)
	}
	if len(plan.Offsets) != 0 || plan.PrefixLen != 0 {
		t.Errorf("empty TileHalf plan = %+v, want zero", plan)
	}
}
