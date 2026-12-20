package pgstore_test

import (
	"context"
	"testing"

	"bn/internal/pgstore"
	"bn/internal/window"
	v1 "bn/schemas/gen/go/biased_nonces/v1"
)

func enableTargetingMode(t *testing.T, source, biasType, position, mode string) {
	t.Helper()
	if _, err := pool.Exec(context.Background(), `
		INSERT INTO bn.attack_targeting (source, bias_type, position, enabled, window_mode)
		VALUES ($1,$2,$3,true,$4)
		ON CONFLICT (source, bias_type, position) DO UPDATE SET enabled=true, window_mode=$4`,
		source, biasType, position, mode); err != nil {
		t.Fatalf("enableTargetingMode %s/%s/%s=%s: %v", source, biasType, position, mode, err)
	}
}

func enableTargetingStep(t *testing.T, source, biasType, position string, stride int) {
	t.Helper()
	if _, err := pool.Exec(context.Background(), `
		INSERT INTO bn.attack_targeting (source, bias_type, position, enabled, window_mode, window_stride)
		VALUES ($1,$2,$3,true,'step',$4)
		ON CONFLICT (source, bias_type, position)
		DO UPDATE SET enabled=true, window_mode='step', window_stride=$4`,
		source, biasType, position, stride); err != nil {
		t.Fatalf("enableTargetingStep %s/%s/%s stride=%d: %v", source, biasType, position, stride, err)
	}
}

func coverageFor(t *testing.T, rows []pgstore.CoverageRow, source, biasType, position string, mode window.Mode) pgstore.CoverageRow {
	t.Helper()
	for _, r := range rows {
		if r.Source == source && r.BiasType == biasType && r.Position == position && r.WindowMode == mode {
			return r
		}
	}
	t.Fatalf("no coverage row for %s %s/%s mode=%s in %+v", source, biasType, position, mode, rows)
	return pgstore.CoverageRow{}
}

func TestAdvanceScheduleCursorAndCoverage_BanksEnabledCell(t *testing.T) {
	ctx := context.Background()
	registerSource(t, "cov-a", false)
	enableTargetingMode(t, "cov-a", "zero", "prefix", "tile")
	s := newBareStore()
	if err := s.RefreshTargeting(ctx); err != nil {
		t.Fatalf("refresh targeting: %v", err)
	}

	if err := s.AdvanceScheduleCursorAndCoverage(ctx, v1.Curve_CURVE_SECP256K1, v1.Algo_ALGO_ECDSA, "cov-a", 100); err != nil {
		t.Fatalf("advance: %v", err)
	}

	rows, err := s.ScheduleCoverage(ctx)
	if err != nil {
		t.Fatalf("read coverage: %v", err)
	}
	got := coverageFor(t, rows, "cov-a", "zero", "prefix", window.Tile)
	if got.LastKeyID != 100 {
		t.Errorf("last_key_id = %d, want 100", got.LastKeyID)
	}

	var cur int64
	if err := pool.QueryRow(ctx,
		`SELECT last_key_id FROM bn.schedule_cursor WHERE curve=$1 AND algo=$2 AND source=$3`,
		int16(v1.Curve_CURVE_SECP256K1), int16(v1.Algo_ALGO_ECDSA), "cov-a").Scan(&cur); err != nil {
		t.Fatalf("read cursor: %v", err)
	}
	if cur != 100 {
		t.Errorf("schedule_cursor last_key_id = %d, want 100", cur)
	}
}

func TestScheduleCoverage_ClassFilterFreezesOmittedClass(t *testing.T) {
	ctx := context.Background()
	registerSource(t, "cov-filter", false)
	enableTargetingMode(t, "cov-filter", "zero", "prefix", "tile")
	enableTargetingMode(t, "cov-filter", "zero", "suffix", "tile")
	s := newBareStore()
	if err := s.RefreshTargeting(ctx); err != nil {
		t.Fatalf("refresh targeting: %v", err)
	}
	classes, err := pgstore.ParseScheduleClasses([]string{"zero-prefix"})
	if err != nil {
		t.Fatalf("ParseScheduleClasses: %v", err)
	}
	if err := s.SetScheduleClasses("cov-filter", classes); err != nil {
		t.Fatalf("SetScheduleClasses: %v", err)
	}

	if err := s.AdvanceScheduleCursorAndCoverage(ctx, v1.Curve_CURVE_SECP256K1, v1.Algo_ALGO_ECDSA, "cov-filter", 100); err != nil {
		t.Fatalf("advance: %v", err)
	}
	rows, err := s.ScheduleCoverage(ctx)
	if err != nil {
		t.Fatalf("read coverage: %v", err)
	}
	got := coverageFor(t, rows, "cov-filter", "zero", "prefix", window.Tile)
	if got.LastKeyID != 100 {
		t.Errorf("zero-prefix last_key_id = %d, want 100", got.LastKeyID)
	}
	for _, r := range rows {
		if r.Source == "cov-filter" && r.Position == "suffix" {
			t.Errorf("unexpected coverage row for the filtered-out zero-suffix class: %+v", r)
		}
	}
}

func TestScheduleCoverage_OverrideBanksUnderOverrideMode(t *testing.T) {
	ctx := context.Background()
	registerSource(t, "cov-ovr", false)
	enableTargetingMode(t, "cov-ovr", "zero", "prefix", "tile2")
	s := newBareStore()
	if err := s.RefreshTargeting(ctx); err != nil {
		t.Fatalf("refresh targeting: %v", err)
	}
	s.SetScheduleWindowModeOverride(window.TileHalf)

	if err := s.AdvanceScheduleCursorAndCoverage(ctx, v1.Curve_CURVE_SECP256K1, v1.Algo_ALGO_ECDSA, "cov-ovr", 100); err != nil {
		t.Fatalf("advance: %v", err)
	}
	rows, err := s.ScheduleCoverage(ctx)
	if err != nil {
		t.Fatalf("read coverage: %v", err)
	}
	got := coverageFor(t, rows, "cov-ovr", "zero", "prefix", window.TileHalf)
	if got.LastKeyID != 100 {
		t.Errorf("tilehalf last_key_id = %d, want 100", got.LastKeyID)
	}
	if got.WindowStride != 0 {
		t.Errorf("tilehalf window_stride = %d, want 0 (the override modes are stride-less)", got.WindowStride)
	}
	for _, r := range rows {
		if r.Source == "cov-ovr" && r.WindowMode == window.Tile2 {
			t.Errorf("unexpected coverage row banked under the stored mode tile2: %+v", r)
		}
	}
}

func TestScheduleCoverage_OverrideStepStoredBanksNullStride(t *testing.T) {
	ctx := context.Background()
	registerSource(t, "cov-ovr-step", false)
	enableTargetingStep(t, "cov-ovr-step", "zero", "prefix", 5)
	s := newBareStore()
	if err := s.RefreshTargeting(ctx); err != nil {
		t.Fatalf("refresh targeting: %v", err)
	}
	s.SetScheduleWindowModeOverride(window.TileHalf)

	if err := s.AdvanceScheduleCursorAndCoverage(ctx, v1.Curve_CURVE_SECP256K1, v1.Algo_ALGO_ECDSA, "cov-ovr-step", 100); err != nil {
		t.Fatalf("advance (override must null the step stride): %v", err)
	}
	rows, err := s.ScheduleCoverage(ctx)
	if err != nil {
		t.Fatalf("read coverage: %v", err)
	}
	got := coverageFor(t, rows, "cov-ovr-step", "zero", "prefix", window.TileHalf)
	if got.LastKeyID != 100 {
		t.Errorf("tilehalf last_key_id = %d, want 100", got.LastKeyID)
	}
	if got.WindowStride != 0 {
		t.Errorf("tilehalf window_stride = %d, want 0 (the step stride must not carry over)", got.WindowStride)
	}
	for _, r := range rows {
		if r.Source == "cov-ovr-step" && r.WindowMode == window.Step {
			t.Errorf("unexpected coverage row banked under the stored step mode: %+v", r)
		}
	}
}

func TestScheduleCoverage_MonotonicGreatest(t *testing.T) {
	ctx := context.Background()
	registerSource(t, "cov-mono", false)
	enableTargetingMode(t, "cov-mono", "zero", "prefix", "tile")
	s := newBareStore()
	if err := s.RefreshTargeting(ctx); err != nil {
		t.Fatalf("refresh: %v", err)
	}
	if err := s.AdvanceScheduleCursorAndCoverage(ctx, v1.Curve_CURVE_SECP256K1, v1.Algo_ALGO_ECDSA, "cov-mono", 100); err != nil {
		t.Fatalf("advance 100: %v", err)
	}
	if err := s.AdvanceScheduleCursorAndCoverage(ctx, v1.Curve_CURVE_SECP256K1, v1.Algo_ALGO_ECDSA, "cov-mono", 50); err != nil {
		t.Fatalf("advance 50: %v", err)
	}
	rows, err := s.ScheduleCoverage(ctx)
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	if got := coverageFor(t, rows, "cov-mono", "zero", "prefix", window.Tile).LastKeyID; got != 100 {
		t.Errorf("last_key_id = %d, want 100 (a lower re-bank must not regress)", got)
	}
}

func TestScheduleCoverage_ModeFlipFreezesThenResumes(t *testing.T) {
	ctx := context.Background()
	registerSource(t, "cov-flip", false)
	s := newBareStore()
	adv := func(keyID int64) {
		t.Helper()
		if err := s.RefreshTargeting(ctx); err != nil {
			t.Fatalf("refresh: %v", err)
		}
		if err := s.AdvanceScheduleCursorAndCoverage(ctx, v1.Curve_CURVE_SECP256K1, v1.Algo_ALGO_ECDSA, "cov-flip", keyID); err != nil {
			t.Fatalf("advance %d: %v", keyID, err)
		}
	}

	enableTargetingMode(t, "cov-flip", "zero", "prefix", "tile")
	adv(100)

	enableTargetingMode(t, "cov-flip", "zero", "prefix", "none")
	adv(200)

	enableTargetingMode(t, "cov-flip", "zero", "prefix", "tile")
	adv(300)

	rows, err := s.ScheduleCoverage(ctx)
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	if got := coverageFor(t, rows, "cov-flip", "zero", "prefix", window.Tile).LastKeyID; got != 300 {
		t.Errorf("tile last_key_id = %d, want 300 (resumed via GREATEST)", got)
	}
	if got := coverageFor(t, rows, "cov-flip", "zero", "prefix", window.None).LastKeyID; got != 200 {
		t.Errorf("none last_key_id = %d, want 200 (frozen when tile re-enabled)", got)
	}
}

func TestScheduleCoverage_MultiClassAndSkipsPooled(t *testing.T) {
	ctx := context.Background()
	registerSource(t, "cov-multi", false)
	enableTargetingMode(t, "cov-multi", "zero", "prefix", "tile")
	enableTargetingMode(t, "cov-multi", "common", "suffix", "slide")
	s := newBareStore()
	if err := s.RefreshTargeting(ctx); err != nil {
		t.Fatalf("refresh: %v", err)
	}
	if err := s.AdvanceScheduleCursorAndCoverage(ctx, v1.Curve_CURVE_SECP256K1, v1.Algo_ALGO_ECDSA, "cov-multi", 100); err != nil {
		t.Fatalf("advance source: %v", err)
	}
	if err := s.AdvanceScheduleCursorAndCoverage(ctx, v1.Curve_CURVE_SECP256K1, v1.Algo_ALGO_ECDSA, "@pooled", 100); err != nil {
		t.Fatalf("advance pooled: %v", err)
	}

	rows, err := s.ScheduleCoverage(ctx)
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	_ = coverageFor(t, rows, "cov-multi", "zero", "prefix", window.Tile)
	_ = coverageFor(t, rows, "cov-multi", "common", "suffix", window.Slide)
	for _, r := range rows {
		if r.Source == "@pooled" {
			t.Errorf("@pooled must not be coverage-tracked, got row %+v", r)
		}
	}
	var cur int64
	if err := pool.QueryRow(ctx,
		`SELECT last_key_id FROM bn.schedule_cursor WHERE source='@pooled'`).Scan(&cur); err != nil {
		t.Fatalf("read pooled cursor: %v", err)
	}
	if cur != 100 {
		t.Errorf("pooled cursor = %d, want 100", cur)
	}
}

func TestScheduleCoverage_StepModeStridePersistsAndOverwrites(t *testing.T) {
	ctx := context.Background()
	registerSource(t, "cov-step", false)
	enableTargetingStep(t, "cov-step", "common", "offset", 8)
	s := newBareStore()
	if err := s.RefreshTargeting(ctx); err != nil {
		t.Fatalf("refresh: %v", err)
	}
	if err := s.AdvanceScheduleCursorAndCoverage(ctx, v1.Curve_CURVE_SECP256K1, v1.Algo_ALGO_ECDSA, "cov-step", 100); err != nil {
		t.Fatalf("advance 100: %v", err)
	}
	rows, err := s.ScheduleCoverage(ctx)
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	got := coverageFor(t, rows, "cov-step", "common", "offset", window.Step)
	if got.WindowStride != 8 {
		t.Errorf("window_stride = %d, want 8 (step stride persisted through the coverage row)", got.WindowStride)
	}
	if got.LastKeyID != 100 {
		t.Errorf("last_key_id = %d, want 100", got.LastKeyID)
	}

	enableTargetingStep(t, "cov-step", "common", "offset", 4)
	if err := s.RefreshTargeting(ctx); err != nil {
		t.Fatalf("refresh 2: %v", err)
	}
	if err := s.AdvanceScheduleCursorAndCoverage(ctx, v1.Curve_CURVE_SECP256K1, v1.Algo_ALGO_ECDSA, "cov-step", 200); err != nil {
		t.Fatalf("advance 200: %v", err)
	}
	rows, err = s.ScheduleCoverage(ctx)
	if err != nil {
		t.Fatalf("read 2: %v", err)
	}
	got = coverageFor(t, rows, "cov-step", "common", "offset", window.Step)
	if got.WindowStride != 4 {
		t.Errorf("window_stride = %d, want 4 (overwritten in place, not frozen)", got.WindowStride)
	}
	if got.LastKeyID != 200 {
		t.Errorf("last_key_id = %d, want 200 (same step row advanced)", got.LastKeyID)
	}
	nStep := 0
	for _, r := range rows {
		if r.Source == "cov-step" && r.WindowMode == window.Step {
			nStep++
		}
	}
	if nStep != 1 {
		t.Errorf("step coverage rows = %d, want 1 (a stride change overwrites, not freezes)", nStep)
	}
}
