package pgstore_test

import (
	"context"
	"testing"

	"google.golang.org/protobuf/proto"

	"bn/internal/pgstore"
	"bn/internal/window"
	v1 "bn/schemas/gen/go/biased_nonces/v1"
)

func scheduleCells(jobs []pgstore.DispatchJob) []pgstore.DispatchCell {
	var out []pgstore.DispatchCell
	for _, j := range jobs {
		out = append(out, j.Cells...)
	}
	return out
}

func TestScheduleKeyChunksEnumeratesFullHistorySlide(t *testing.T) {
	reset(t)
	resetSigs(t)
	s := newBareStore()
	ctx := context.Background()
	if err := s.SetTargetingBatch(ctx, []string{testSource}, []string{"zero"}, []string{"prefix"},
		true, "", pgstore.WindowPlan{Mode: window.Slide}); err != nil {
		t.Fatalf("enable slide: %v", err)
	}
	seedParam(t, v1.Curve_CURVE_SECP256K1, v1.Algo_ALGO_ECDSA, 4)
	if err := s.RefreshTargeting(ctx); err != nil {
		t.Fatalf("refresh targeting: %v", err)
	}
	pubkey := []byte("pubkey-sched-slide")
	keyID := keyIDOf(t, s, pubkey)
	sigs := realECDSASigs(t, 7)
	if _, _, err := ingestAndDrain(t, s, ctx, pgstore.IngestUpdate{
		Pubkey: pubkey, KeyID: keyID, Source: testSource,
		Curve: v1.Curve_CURVE_SECP256K1, Algo: v1.Algo_ALGO_ECDSA, Sigs: sigs,
	}); err != nil {
		t.Fatalf("apply: %v", err)
	}

	kt := pgstore.KeyTarget{Pubkey: pubkey, KeyID: keyID, SignatureCount: 7}
	axisNorm, err := s.AxisNormalized(ctx, testSource)
	if err != nil {
		t.Fatalf("AxisNormalized: %v", err)
	}
	jobs, cells, _, err := s.ScheduleKeyChunks(ctx, kt, v1.Curve_CURVE_SECP256K1, v1.Algo_ALGO_ECDSA, testSource, axisNorm)
	if err != nil {
		t.Fatalf("ScheduleKeyChunks: %v", err)
	}
	if cells != 1 {
		t.Fatalf("cells = %d, want 1 (the single N=4 cell)", cells)
	}
	var ends []int64
	for _, ch := range scheduleCells(jobs) {
		if ch.N != 4 {
			t.Fatalf("cell N = %d, want 4", ch.N)
		}
		ends = append(ends, ch.EndSeqs...)
	}
	want := []int64{sigs[3].IngestSeq, sigs[4].IngestSeq, sigs[5].IngestSeq, sigs[6].IngestSeq}
	if !equalInt64Slice(ends, want) {
		t.Fatalf("scheduled window ends = %v, want %v (all four slide windows over count 7)", ends, want)
	}
}

func TestScheduleKeyChunksGappedIngestSeq(t *testing.T) {
	reset(t)
	resetSigs(t)
	s := newBareStore()
	ctx := context.Background()
	if err := s.SetTargetingBatch(ctx, []string{testSource}, []string{"zero"}, []string{"prefix"},
		true, "", pgstore.WindowPlan{Mode: window.Slide}); err != nil {
		t.Fatalf("enable slide: %v", err)
	}
	seedParam(t, v1.Curve_CURVE_SECP256K1, v1.Algo_ALGO_ECDSA, 4)
	if err := s.RefreshTargeting(ctx); err != nil {
		t.Fatalf("refresh targeting: %v", err)
	}
	pubkey := []byte("pubkey-sched-gap")
	keyID := keyIDOf(t, s, pubkey)
	sigs := realECDSASigs(t, 7)
	gapped := []int64{10, 25, 100, 7000, 90000, 90001, 90002}
	for i := range sigs {
		sigs[i].IngestSeq = gapped[i]
	}
	if _, _, err := ingestAndDrain(t, s, ctx, pgstore.IngestUpdate{
		Pubkey: pubkey, KeyID: keyID, Source: testSource,
		Curve: v1.Curve_CURVE_SECP256K1, Algo: v1.Algo_ALGO_ECDSA, Sigs: sigs,
	}); err != nil {
		t.Fatalf("apply: %v", err)
	}

	kt := pgstore.KeyTarget{Pubkey: pubkey, KeyID: keyID, SignatureCount: 7}
	axisNorm, err := s.AxisNormalized(ctx, testSource)
	if err != nil {
		t.Fatalf("AxisNormalized: %v", err)
	}
	jobs, _, _, err := s.ScheduleKeyChunks(ctx, kt, v1.Curve_CURVE_SECP256K1, v1.Algo_ALGO_ECDSA, testSource, axisNorm)
	if err != nil {
		t.Fatalf("ScheduleKeyChunks: %v", err)
	}
	var ends []int64
	for _, ch := range scheduleCells(jobs) {
		ends = append(ends, ch.EndSeqs...)
	}
	want := []int64{gapped[3], gapped[4], gapped[5], gapped[6]}
	if !equalInt64Slice(ends, want) {
		t.Fatalf("gapped slide ends = %v, want %v (positional ordinal→value, not ordinal)", ends, want)
	}
}

func TestScheduleKeyChunksReadsTileMode(t *testing.T) {
	reset(t)
	resetSigs(t)
	s := newBareStore()
	ctx := context.Background()
	if err := s.SetTargetingBatch(ctx, []string{testSource}, []string{"zero"}, []string{"prefix"},
		true, "", pgstore.WindowPlan{Mode: window.Tile}); err != nil {
		t.Fatalf("enable tile: %v", err)
	}
	seedParam(t, v1.Curve_CURVE_SECP256K1, v1.Algo_ALGO_ECDSA, 4)
	if err := s.RefreshTargeting(ctx); err != nil {
		t.Fatalf("refresh targeting: %v", err)
	}
	pubkey := []byte("pubkey-sched-tile")
	keyID := keyIDOf(t, s, pubkey)
	sigs := realECDSASigs(t, 8)
	if _, _, err := ingestAndDrain(t, s, ctx, pgstore.IngestUpdate{
		Pubkey: pubkey, KeyID: keyID, Source: testSource,
		Curve: v1.Curve_CURVE_SECP256K1, Algo: v1.Algo_ALGO_ECDSA, Sigs: sigs,
	}); err != nil {
		t.Fatalf("apply: %v", err)
	}
	kt := pgstore.KeyTarget{Pubkey: pubkey, KeyID: keyID, SignatureCount: 8}
	axisNorm, err := s.AxisNormalized(ctx, testSource)
	if err != nil {
		t.Fatalf("AxisNormalized: %v", err)
	}
	jobs, _, _, err := s.ScheduleKeyChunks(ctx, kt, v1.Curve_CURVE_SECP256K1, v1.Algo_ALGO_ECDSA, testSource, axisNorm)
	if err != nil {
		t.Fatalf("ScheduleKeyChunks: %v", err)
	}
	var ends []int64
	for _, ch := range scheduleCells(jobs) {
		ends = append(ends, ch.EndSeqs...)
	}
	want := []int64{sigs[3].IngestSeq, sigs[7].IngestSeq}
	if !equalInt64Slice(ends, want) {
		t.Fatalf("scheduled tile ends = %v, want disjoint ordinals 4,8 %v", ends, want)
	}
}

func TestScheduleKeyChunksWindowModeOverride(t *testing.T) {
	reset(t)
	resetSigs(t)
	s := newBareStore()
	ctx := context.Background()
	if err := s.SetTargetingBatch(ctx, []string{testSource}, []string{"zero"}, []string{"prefix"},
		true, "", pgstore.WindowPlan{Mode: window.Tile}); err != nil {
		t.Fatalf("enable tile: %v", err)
	}
	seedParam(t, v1.Curve_CURVE_SECP256K1, v1.Algo_ALGO_ECDSA, 4)
	if err := s.RefreshTargeting(ctx); err != nil {
		t.Fatalf("refresh targeting: %v", err)
	}
	s.SetScheduleWindowModeOverride(window.TileHalf)

	pubkey := []byte("pubkey-sched-override")
	keyID := keyIDOf(t, s, pubkey)
	sigs := realECDSASigs(t, 12)
	if _, _, err := ingestAndDrain(t, s, ctx, pgstore.IngestUpdate{
		Pubkey: pubkey, KeyID: keyID, Source: testSource,
		Curve: v1.Curve_CURVE_SECP256K1, Algo: v1.Algo_ALGO_ECDSA, Sigs: sigs,
	}); err != nil {
		t.Fatalf("apply: %v", err)
	}
	kt := pgstore.KeyTarget{Pubkey: pubkey, KeyID: keyID, SignatureCount: 12}
	axisNorm, err := s.AxisNormalized(ctx, testSource)
	if err != nil {
		t.Fatalf("AxisNormalized: %v", err)
	}
	jobs, _, _, err := s.ScheduleKeyChunks(ctx, kt, v1.Curve_CURVE_SECP256K1, v1.Algo_ALGO_ECDSA, testSource, axisNorm)
	if err != nil {
		t.Fatalf("ScheduleKeyChunks: %v", err)
	}
	var ends []int64
	for _, ch := range scheduleCells(jobs) {
		ends = append(ends, ch.EndSeqs...)
	}
	want := []int64{sigs[5].IngestSeq, sigs[9].IngestSeq}
	if !equalInt64Slice(ends, want) {
		t.Fatalf("override tilehalf ends = %v, want ordinals 6,10 %v (NOT the stored tile's 4,8,12)", ends, want)
	}
}

func TestScheduleKeyChunksWindowModeOverrideStepStored(t *testing.T) {
	reset(t)
	resetSigs(t)
	s := newBareStore()
	ctx := context.Background()
	if err := s.SetTargetingBatch(ctx, []string{testSource}, []string{"zero"}, []string{"prefix"},
		true, "", pgstore.WindowPlan{Mode: window.Step, Stride: 5}); err != nil {
		t.Fatalf("enable step: %v", err)
	}
	seedParam(t, v1.Curve_CURVE_SECP256K1, v1.Algo_ALGO_ECDSA, 4)
	if err := s.RefreshTargeting(ctx); err != nil {
		t.Fatalf("refresh targeting: %v", err)
	}
	s.SetScheduleWindowModeOverride(window.TileHalf)

	pubkey := []byte("pubkey-sched-override-step")
	keyID := keyIDOf(t, s, pubkey)
	sigs := realECDSASigs(t, 12)
	if _, _, err := ingestAndDrain(t, s, ctx, pgstore.IngestUpdate{
		Pubkey: pubkey, KeyID: keyID, Source: testSource,
		Curve: v1.Curve_CURVE_SECP256K1, Algo: v1.Algo_ALGO_ECDSA, Sigs: sigs,
	}); err != nil {
		t.Fatalf("apply: %v", err)
	}
	kt := pgstore.KeyTarget{Pubkey: pubkey, KeyID: keyID, SignatureCount: 12}
	axisNorm, err := s.AxisNormalized(ctx, testSource)
	if err != nil {
		t.Fatalf("AxisNormalized: %v", err)
	}
	jobs, _, _, err := s.ScheduleKeyChunks(ctx, kt, v1.Curve_CURVE_SECP256K1, v1.Algo_ALGO_ECDSA, testSource, axisNorm)
	if err != nil {
		t.Fatalf("ScheduleKeyChunks (override must zero the step stride): %v", err)
	}
	var ends []int64
	for _, ch := range scheduleCells(jobs) {
		ends = append(ends, ch.EndSeqs...)
	}
	want := []int64{sigs[5].IngestSeq, sigs[9].IngestSeq}
	if !equalInt64Slice(ends, want) {
		t.Fatalf("override tilehalf (step-stored) ends = %v, want 6,10 %v", ends, want)
	}
}

func TestScheduleKeyChunksPooledDerivedMode(t *testing.T) {
	reset(t)
	resetSigs(t)
	s := newBareStore()
	ctx := context.Background()
	registerSource(t, "srca", false)
	registerSource(t, "srcb", false)
	if err := s.SetTargetingBatch(ctx, []string{"srca"}, []string{"zero"}, []string{"prefix"},
		true, "", pgstore.WindowPlan{Mode: window.None}); err != nil {
		t.Fatalf("enable srca none: %v", err)
	}
	if err := s.SetTargetingBatch(ctx, []string{"srcb"}, []string{"zero"}, []string{"prefix"},
		true, "", pgstore.WindowPlan{Mode: window.Tile}); err != nil {
		t.Fatalf("enable srcb tile: %v", err)
	}
	seedParam(t, v1.Curve_CURVE_SECP256K1, v1.Algo_ALGO_ECDSA, 4)
	if err := s.RefreshTargeting(ctx); err != nil {
		t.Fatalf("refresh targeting: %v", err)
	}
	pubkey := []byte("pubkey-sched-pooled")
	keyID := keyIDOf(t, s, pubkey)
	a := realECDSASigs(t, 4)
	if _, _, err := ingestAndDrain(t, s, ctx, pgstore.IngestUpdate{
		Pubkey: pubkey, KeyID: keyID, Source: "srca",
		Curve: v1.Curve_CURVE_SECP256K1, Algo: v1.Algo_ALGO_ECDSA, Sigs: a,
	}); err != nil {
		t.Fatalf("srca apply: %v", err)
	}
	b := realECDSASigs(t, 4)
	if _, _, err := ingestAndDrain(t, s, ctx, pgstore.IngestUpdate{
		Pubkey: pubkey, KeyID: keyID, Source: "srcb",
		Curve: v1.Curve_CURVE_SECP256K1, Algo: v1.Algo_ALGO_ECDSA, Sigs: b,
	}); err != nil {
		t.Fatalf("srcb apply: %v", err)
	}

	kt := pgstore.KeyTarget{Pubkey: pubkey, KeyID: keyID, SignatureCount: 8}
	axisNorm, err := s.AxisNormalized(ctx, "@pooled")
	if err != nil {
		t.Fatalf("AxisNormalized @pooled: %v", err)
	}
	jobs, _, _, err := s.ScheduleKeyChunks(ctx, kt, v1.Curve_CURVE_SECP256K1, v1.Algo_ALGO_ECDSA, "@pooled", axisNorm)
	if err != nil {
		t.Fatalf("ScheduleKeyChunks @pooled: %v", err)
	}
	var ends []int64
	for _, ch := range scheduleCells(jobs) {
		ends = append(ends, ch.EndSeqs...)
	}
	want := []int64{a[3].IngestSeq, b[3].IngestSeq}
	if !equalInt64Slice(ends, want) {
		t.Fatalf("pooled scheduled ends = %v, want merged ordinals 4,8 %v (derived tile)", ends, want)
	}
}

func TestScheduleKeyChunksMixedModeBoundsToWidestCell(t *testing.T) {
	reset(t)
	resetSigs(t)
	s := newBareStore()
	ctx := context.Background()
	if err := s.SetTargetingBatch(ctx, []string{testSource}, []string{"zero"}, []string{"prefix"},
		true, "", pgstore.WindowPlan{Mode: window.None}); err != nil {
		t.Fatalf("enable none prefix: %v", err)
	}
	if err := s.SetTargetingBatch(ctx, []string{testSource}, []string{"zero"}, []string{"suffix"},
		true, "", pgstore.WindowPlan{Mode: window.Slide}); err != nil {
		t.Fatalf("enable slide suffix: %v", err)
	}
	seedParam(t, v1.Curve_CURVE_SECP256K1, v1.Algo_ALGO_ECDSA, 4)
	if _, err := pool.Exec(ctx, `
		INSERT INTO bn.attack_params
		  (curve, algo, bias_type, bias_position, bias_size, signature_count, reduction, eliminate_alpha, normalized)
		VALUES ($1,$2,1,2,128,4,'flatter',true,false)`,
		int16(v1.Curve_CURVE_SECP256K1), int16(v1.Algo_ALGO_ECDSA)); err != nil {
		t.Fatalf("seed zero-suffix param: %v", err)
	}
	if err := s.RefreshTargeting(ctx); err != nil {
		t.Fatalf("refresh targeting: %v", err)
	}
	pubkey := []byte("pubkey-sched-mixed")
	keyID := keyIDOf(t, s, pubkey)
	sigs := realECDSASigs(t, 12)
	if _, _, err := ingestAndDrain(t, s, ctx, pgstore.IngestUpdate{
		Pubkey: pubkey, KeyID: keyID, Source: testSource,
		Curve: v1.Curve_CURVE_SECP256K1, Algo: v1.Algo_ALGO_ECDSA, Sigs: sigs,
	}); err != nil {
		t.Fatalf("apply: %v", err)
	}
	kt := pgstore.KeyTarget{Pubkey: pubkey, KeyID: keyID, SignatureCount: 12}
	axisNorm, err := s.AxisNormalized(ctx, testSource)
	if err != nil {
		t.Fatalf("AxisNormalized: %v", err)
	}
	jobs, cells, _, err := s.ScheduleKeyChunks(ctx, kt, v1.Curve_CURVE_SECP256K1, v1.Algo_ALGO_ECDSA, testSource, axisNorm)
	if err != nil {
		t.Fatalf("ScheduleKeyChunks: %v (a too-tight fetch bound would trip the drift guard here)", err)
	}
	if cells != 2 {
		t.Fatalf("cells = %d, want 2 (zero-prefix none + zero-suffix slide)", cells)
	}
	if len(jobs) != 1 {
		t.Fatalf("jobs = %d, want 1 shared-pool job bundling both cells (C→1)", len(jobs))
	}
	if len(jobs[0].Cells) != 2 {
		t.Fatalf("job cells = %d, want 2 (none + slide bundled)", len(jobs[0].Cells))
	}
	var noneEnds, slideEnds []int64
	for _, ch := range scheduleCells(jobs) {
		switch ch.Param.BiasPosition {
		case 1:
			noneEnds = append(noneEnds, ch.EndSeqs...)
		case 2:
			slideEnds = append(slideEnds, ch.EndSeqs...)
		default:
			t.Fatalf("unexpected bias position %d", ch.Param.BiasPosition)
		}
	}
	if want := []int64{sigs[3].IngestSeq}; !equalInt64Slice(noneEnds, want) {
		t.Fatalf("none-mode ends = %v, want %v (oldest-N single window)", noneEnds, want)
	}
	var wantSlide []int64
	for i := 3; i < 12; i++ {
		wantSlide = append(wantSlide, sigs[i].IngestSeq)
	}
	if !equalInt64Slice(slideEnds, wantSlide) {
		t.Fatalf("slide-mode ends = %v, want %v (all windows over count 12)", slideEnds, wantSlide)
	}
}

func TestScheduleKeyChunksClassFilter(t *testing.T) {
	reset(t)
	resetSigs(t)
	s := newBareStore()
	ctx := context.Background()
	if err := s.SetTargetingBatch(ctx, []string{testSource}, []string{"zero"}, []string{"prefix"},
		true, "", pgstore.WindowPlan{Mode: window.Slide}); err != nil {
		t.Fatalf("enable zero-prefix: %v", err)
	}
	if err := s.SetTargetingBatch(ctx, []string{testSource}, []string{"zero"}, []string{"suffix"},
		true, "", pgstore.WindowPlan{Mode: window.Slide}); err != nil {
		t.Fatalf("enable zero-suffix: %v", err)
	}
	seedParam(t, v1.Curve_CURVE_SECP256K1, v1.Algo_ALGO_ECDSA, 4)
	if _, err := pool.Exec(ctx, `
		INSERT INTO bn.attack_params
		  (curve, algo, bias_type, bias_position, bias_size, signature_count, reduction, eliminate_alpha, normalized)
		VALUES ($1,$2,1,2,128,4,'flatter',true,false)`,
		int16(v1.Curve_CURVE_SECP256K1), int16(v1.Algo_ALGO_ECDSA)); err != nil {
		t.Fatalf("seed zero-suffix param: %v", err)
	}
	if err := s.RefreshTargeting(ctx); err != nil {
		t.Fatalf("refresh targeting: %v", err)
	}
	classes, err := pgstore.ParseScheduleClasses([]string{"zero-prefix"})
	if err != nil {
		t.Fatalf("ParseScheduleClasses: %v", err)
	}
	if err := s.SetScheduleClasses(testSource, classes); err != nil {
		t.Fatalf("SetScheduleClasses: %v", err)
	}

	pubkey := []byte("pubkey-sched-classfilter")
	keyID := keyIDOf(t, s, pubkey)
	sigs := realECDSASigs(t, 12)
	if _, _, err := ingestAndDrain(t, s, ctx, pgstore.IngestUpdate{
		Pubkey: pubkey, KeyID: keyID, Source: testSource,
		Curve: v1.Curve_CURVE_SECP256K1, Algo: v1.Algo_ALGO_ECDSA, Sigs: sigs,
	}); err != nil {
		t.Fatalf("apply: %v", err)
	}
	kt := pgstore.KeyTarget{Pubkey: pubkey, KeyID: keyID, SignatureCount: 12}
	axisNorm, err := s.AxisNormalized(ctx, testSource)
	if err != nil {
		t.Fatalf("AxisNormalized: %v", err)
	}
	jobs, cells, _, err := s.ScheduleKeyChunks(ctx, kt, v1.Curve_CURVE_SECP256K1, v1.Algo_ALGO_ECDSA, testSource, axisNorm)
	if err != nil {
		t.Fatalf("ScheduleKeyChunks: %v", err)
	}
	if cells != 1 {
		t.Fatalf("cells = %d, want 1 (only the named zero-prefix cell; zero-suffix filtered out)", cells)
	}
	for _, ch := range scheduleCells(jobs) {
		if ch.Param.BiasPosition != 1 {
			t.Fatalf("scheduled a cell at bias_position %d; want only prefix (1) under --class zero-prefix", ch.Param.BiasPosition)
		}
	}
}

func TestScheduleSharedPoolJobEmbedsPool(t *testing.T) {
	reset(t)
	resetSigs(t)
	s := newBareStore()
	ctx := context.Background()
	if err := s.SetTargetingBatch(ctx, []string{testSource}, []string{"zero"}, []string{"prefix"},
		true, "", pgstore.WindowPlan{Mode: window.Slide}); err != nil {
		t.Fatalf("enable slide: %v", err)
	}
	seedParam(t, v1.Curve_CURVE_SECP256K1, v1.Algo_ALGO_ECDSA, 4)
	if err := s.RefreshTargeting(ctx); err != nil {
		t.Fatalf("refresh targeting: %v", err)
	}
	pubkey := []byte("pubkey-sched-build")
	keyID := keyIDOf(t, s, pubkey)
	sigs := realECDSASigs(t, 6)
	if _, _, err := ingestAndDrain(t, s, ctx, pgstore.IngestUpdate{
		Pubkey: pubkey, KeyID: keyID, Source: testSource,
		Curve: v1.Curve_CURVE_SECP256K1, Algo: v1.Algo_ALGO_ECDSA, Sigs: sigs,
	}); err != nil {
		t.Fatalf("apply: %v", err)
	}
	kt := pgstore.KeyTarget{Pubkey: pubkey, KeyID: keyID, SignatureCount: 6}
	axisNorm, err := s.AxisNormalized(ctx, testSource)
	if err != nil {
		t.Fatalf("AxisNormalized: %v", err)
	}
	jobs, _, _, err := s.ScheduleKeyChunks(ctx, kt, v1.Curve_CURVE_SECP256K1, v1.Algo_ALGO_ECDSA, testSource, axisNorm)
	if err != nil {
		t.Fatalf("ScheduleKeyChunks: %v", err)
	}
	if len(jobs) == 0 {
		t.Fatal("no jobs planned")
	}
	pool, err := s.FetchSlideWindowPool(ctx, keyID, testSource, jobs[0].UnionEndSeqs, jobs[0].MaxN)
	if err != nil {
		t.Fatalf("FetchSlideWindowPool: %v", err)
	}
	job, stale, _, err := s.BuildDispatchWindowJob(jobs[0], pool)
	if err != nil {
		t.Fatalf("BuildDispatchWindowJob: %v", err)
	}
	if stale != 0 {
		t.Fatalf("stale = %d, want 0 (immutable history, no dropped windows)", stale)
	}
	if job.Source != testSource {
		t.Errorf("job source = %q, want %q", job.Source, testSource)
	}
	if len(job.Params) != 1 || job.Params[0].SignatureCount != 4 {
		t.Errorf("job params = %+v, want exactly one N=4 cell", job.Params)
	}
	if want := len(jobs[0].Cells[0].EndSeqs); len(job.Params[0].WindowOffsets) != want {
		t.Errorf("job.Params[0].WindowOffsets = %+v, want one offset per window (%d)", job.Params[0].WindowOffsets, want)
	}
	if len(job.Signatures) == 0 {
		t.Error("job embeds no signatures; the worker cannot run it")
	}
	for _, off := range job.Params[0].WindowOffsets {
		if int(off)+4 > len(job.Signatures) {
			t.Fatalf("window offset %d + N=4 overruns the %d-signature pool", off, len(job.Signatures))
		}
	}
}

func TestScheduleSharedPoolJobMatchesSingleCellEmbed(t *testing.T) {
	reset(t)
	resetSigs(t)
	s := newBareStore()
	ctx := context.Background()
	defer pgstore.SetLiveSlideCapsForTest(1_000_000, 5)()
	if err := s.SetTargetingBatch(ctx, []string{testSource}, []string{"zero"}, []string{"prefix"},
		true, "", pgstore.WindowPlan{Mode: window.Slide}); err != nil {
		t.Fatalf("enable slide: %v", err)
	}
	seedParam(t, v1.Curve_CURVE_SECP256K1, v1.Algo_ALGO_ECDSA, 4)
	if err := s.RefreshTargeting(ctx); err != nil {
		t.Fatalf("refresh targeting: %v", err)
	}
	pubkey := []byte("pubkey-sched-equiv")
	keyID := keyIDOf(t, s, pubkey)
	sigs := realECDSASigs(t, 12)
	if _, _, err := ingestAndDrain(t, s, ctx, pgstore.IngestUpdate{
		Pubkey: pubkey, KeyID: keyID, Source: testSource,
		Curve: v1.Curve_CURVE_SECP256K1, Algo: v1.Algo_ALGO_ECDSA, Sigs: sigs,
	}); err != nil {
		t.Fatalf("apply: %v", err)
	}

	kt := pgstore.KeyTarget{Pubkey: pubkey, KeyID: keyID, SignatureCount: 12}
	axisNorm, err := s.AxisNormalized(ctx, testSource)
	if err != nil {
		t.Fatalf("AxisNormalized: %v", err)
	}
	jobs, _, _, err := s.ScheduleKeyChunks(ctx, kt, v1.Curve_CURVE_SECP256K1, v1.Algo_ALGO_ECDSA, testSource, axisNorm)
	if err != nil {
		t.Fatalf("ScheduleKeyChunks: %v", err)
	}
	if len(jobs) < 2 {
		t.Fatalf("want a MULTI-chunk plan (mid-key bands to compare), got %d job(s)", len(jobs))
	}
	for i, j := range jobs {
		if len(j.Cells) != 1 {
			t.Fatalf("job %d has %d cells, want 1 (single-cell key)", i, len(j.Cells))
		}
		ch := j.Cells[0]
		pool, err := s.FetchSlideWindowPool(ctx, keyID, testSource, j.UnionEndSeqs, j.MaxN)
		if err != nil {
			t.Fatalf("job %d FetchSlideWindowPool: %v", i, err)
		}
		got, gstale, _, err := s.BuildDispatchWindowJob(j, pool)
		if err != nil {
			t.Fatalf("job %d BuildDispatchWindowJob: %v", i, err)
		}
		if gstale != 0 {
			t.Fatalf("job %d stale = %d, want 0", i, gstale)
		}
		refPool, err := s.FetchSlideWindowPool(ctx, keyID, testSource, ch.EndSeqs, ch.N)
		if err != nil {
			t.Fatalf("job %d ref FetchSlideWindowPool: %v", i, err)
		}
		refParam, err := ch.Param.ToProto()
		if err != nil {
			t.Fatalf("job %d ref param ToProto: %v", i, err)
		}
		ref := &v1.AttackJob{Params: []*v1.AttackParam{refParam}}
		if err := pgstore.EmbedWindowedJobFromPool(ref, refPool, ch.EndSeqs, ch.IngestOffsets, ch.N, keyID, testSource); err != nil {
			t.Fatalf("job %d ref EmbedWindowedJobFromPool: %v", i, err)
		}
		if !proto.Equal(got.Params[0], ref.Params[0]) {
			t.Fatalf("job %d param/window-plan mismatch:\n got %+v\n ref %+v", i, got.Params[0], ref.Params[0])
		}
		if len(got.Signatures) != len(ref.Signatures) {
			t.Fatalf("job %d embedded %d sigs, ref %d", i, len(got.Signatures), len(ref.Signatures))
		}
		for k := range got.Signatures {
			if !proto.Equal(got.Signatures[k], ref.Signatures[k]) {
				t.Fatalf("job %d signature %d mismatch:\n got %+v\n ref %+v", i, k, got.Signatures[k], ref.Signatures[k])
			}
		}
	}
}
