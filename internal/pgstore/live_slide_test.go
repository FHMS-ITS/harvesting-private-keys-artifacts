package pgstore_test

import (
	"context"
	"testing"

	"bn/internal/pgstore"
	"bn/internal/window"
	v1 "bn/schemas/gen/go/biased_nonces/v1"
)

func TestApplyIngestLiveSlideSchedulesExactTrailingWindows(t *testing.T) {
	reset(t)
	resetSigs(t)
	s := newStore(t)
	ctx := context.Background()
	pubkey := []byte("pubkey-live-slide-multi")
	keyID := keyIDOf(t, s, pubkey)
	seedParam(t, v1.Curve_CURVE_SECP256K1, v1.Algo_ALGO_ECDSA, 4)

	b1 := realECDSASigs(t, 4)
	if _, _, err := ingestAndDrain(t, s, ctx, pgstore.IngestUpdate{
		Pubkey: pubkey, KeyID: keyID, Source: testSource,
		Curve: v1.Curve_CURVE_SECP256K1, Algo: v1.Algo_ALGO_ECDSA, Sigs: b1,
	}); err != nil {
		t.Fatalf("bundle 1 apply: %v", err)
	}
	rows := dispatchedWindowRows(t, pubkey)
	if len(rows) != 1 {
		t.Fatalf("after bundle 1: %d windowed rows, want 1", len(rows))
	}
	if len(rows[0].windowEndSeqs) != 1 || rows[0].windowEndSeqs[0] != b1[3].IngestSeq {
		t.Fatalf("bundle-1 window ends = %v, want [%d] (the 4th sig's ingest_seq)", rows[0].windowEndSeqs, b1[3].IngestSeq)
	}
	if rows[0].fetchCount != 4 {
		t.Fatalf("bundle-1 fetch_count = %d, want 4 (window size N)", rows[0].fetchCount)
	}

	b2 := realECDSASigs(t, 3)
	crossings, _, err := ingestAndDrain(t, s, ctx, pgstore.IngestUpdate{
		Pubkey: pubkey, KeyID: keyID, Source: testSource,
		Curve: v1.Curve_CURVE_SECP256K1, Algo: v1.Algo_ALGO_ECDSA, Sigs: b2,
	})
	if err != nil {
		t.Fatalf("bundle 2 apply: %v", err)
	}
	if len(crossings) != 0 {
		t.Fatalf("bundle 2 crossings = %+v, want 0 (no NEW breakover; trailing windows only)", crossings)
	}
	rows = dispatchedWindowRows(t, pubkey)
	if len(rows) != 2 {
		t.Fatalf("after bundle 2: %d windowed rows, want 2 (bundle 1 + bundle 2, no re-schedule)", len(rows))
	}
	if len(rows[0].windowEndSeqs) != 1 || rows[0].windowEndSeqs[0] != b1[3].IngestSeq {
		t.Fatalf("bundle-1 row perturbed = %v, want [%d] (absolute-seq stability)", rows[0].windowEndSeqs, b1[3].IngestSeq)
	}
	wantB2 := []int64{b2[0].IngestSeq, b2[1].IngestSeq, b2[2].IngestSeq}
	if !equalInt64Slice(rows[1].windowEndSeqs, wantB2) {
		t.Fatalf("bundle-2 windows = %v, want exactly the 3 new sigs %v (no prior window re-scheduled)", rows[1].windowEndSeqs, wantB2)
	}
}

func TestApplyIngestLiveSlideTile(t *testing.T) {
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
	pubkey := []byte("pubkey-slide-tile")
	keyID := keyIDOf(t, s, pubkey)

	sigs := realECDSASigs(t, 8)
	if _, _, err := ingestAndDrain(t, s, ctx, pgstore.IngestUpdate{
		Pubkey: pubkey, KeyID: keyID, Source: testSource,
		Curve: v1.Curve_CURVE_SECP256K1, Algo: v1.Algo_ALGO_ECDSA, Sigs: sigs,
	}); err != nil {
		t.Fatalf("apply: %v", err)
	}
	rows := dispatchedWindowRows(t, pubkey)
	if len(rows) != 1 {
		t.Fatalf("windowed rows = %d, want 1 (one cell, one param)", len(rows))
	}
	want := []int64{sigs[3].IngestSeq, sigs[7].IngestSeq}
	if !equalInt64Slice(rows[0].windowEndSeqs, want) {
		t.Fatalf("tile windows = %v, want disjoint ordinals 4,8 %v", rows[0].windowEndSeqs, want)
	}
}

func TestApplyIngestLiveSlideRespectsStep(t *testing.T) {
	reset(t)
	resetSigs(t)
	s := newBareStore()
	ctx := context.Background()
	if err := s.SetTargetingBatch(ctx, []string{testSource}, []string{"zero"}, []string{"prefix"},
		true, "", pgstore.WindowPlan{Mode: window.Step, Stride: 2}); err != nil {
		t.Fatalf("enable step: %v", err)
	}
	seedParam(t, v1.Curve_CURVE_SECP256K1, v1.Algo_ALGO_ECDSA, 4)
	if err := s.RefreshTargeting(ctx); err != nil {
		t.Fatalf("refresh targeting: %v", err)
	}
	pubkey := []byte("pubkey-slide-step")
	keyID := keyIDOf(t, s, pubkey)

	sigs := realECDSASigs(t, 10)
	if _, _, err := ingestAndDrain(t, s, ctx, pgstore.IngestUpdate{
		Pubkey: pubkey, KeyID: keyID, Source: testSource,
		Curve: v1.Curve_CURVE_SECP256K1, Algo: v1.Algo_ALGO_ECDSA, Sigs: sigs,
	}); err != nil {
		t.Fatalf("apply: %v", err)
	}
	rows := dispatchedWindowRows(t, pubkey)
	if len(rows) != 1 {
		t.Fatalf("windowed rows = %d, want 1", len(rows))
	}
	want := []int64{sigs[3].IngestSeq, sigs[5].IngestSeq, sigs[7].IngestSeq, sigs[9].IngestSeq}
	if !equalInt64Slice(rows[0].windowEndSeqs, want) {
		t.Fatalf("step windows = %v, want ordinals 4,6,8,10 %v", rows[0].windowEndSeqs, want)
	}
}

func TestApplyIngestLiveSlideStepStride3(t *testing.T) {
	reset(t)
	resetSigs(t)
	s := newBareStore()
	ctx := context.Background()
	if err := s.SetTargetingBatch(ctx, []string{testSource}, []string{"zero"}, []string{"prefix"},
		true, "", pgstore.WindowPlan{Mode: window.Step, Stride: 3}); err != nil {
		t.Fatalf("enable step stride 3: %v", err)
	}
	seedParam(t, v1.Curve_CURVE_SECP256K1, v1.Algo_ALGO_ECDSA, 4)
	if err := s.RefreshTargeting(ctx); err != nil {
		t.Fatalf("refresh targeting: %v", err)
	}
	pubkey := []byte("pubkey-slide-step3")
	keyID := keyIDOf(t, s, pubkey)

	sigs := realECDSASigs(t, 14)
	if _, _, err := ingestAndDrain(t, s, ctx, pgstore.IngestUpdate{
		Pubkey: pubkey, KeyID: keyID, Source: testSource,
		Curve: v1.Curve_CURVE_SECP256K1, Algo: v1.Algo_ALGO_ECDSA, Sigs: sigs,
	}); err != nil {
		t.Fatalf("apply: %v", err)
	}
	rows := dispatchedWindowRows(t, pubkey)
	if len(rows) != 1 {
		t.Fatalf("windowed rows = %d, want 1", len(rows))
	}
	want := []int64{sigs[3].IngestSeq, sigs[6].IngestSeq, sigs[9].IngestSeq, sigs[12].IngestSeq}
	if !equalInt64Slice(rows[0].windowEndSeqs, want) {
		t.Fatalf("step-3 windows = %v, want ordinals 4,7,10,13 %v", rows[0].windowEndSeqs, want)
	}
}

func TestApplyIngestLiveNoneOldestOnly(t *testing.T) {
	reset(t)
	resetSigs(t)
	s := newBareStore()
	ctx := context.Background()
	if err := s.SetTargetingBatch(ctx, []string{testSource}, []string{"zero"}, []string{"prefix"},
		true, "", pgstore.WindowPlan{Mode: window.None}); err != nil {
		t.Fatalf("enable none: %v", err)
	}
	seedParam(t, v1.Curve_CURVE_SECP256K1, v1.Algo_ALGO_ECDSA, 4)
	if err := s.RefreshTargeting(ctx); err != nil {
		t.Fatalf("refresh targeting: %v", err)
	}
	pubkey := []byte("pubkey-none-oldest")
	keyID := keyIDOf(t, s, pubkey)

	b1 := realECDSASigs(t, 4)
	if _, _, err := ingestAndDrain(t, s, ctx, pgstore.IngestUpdate{
		Pubkey: pubkey, KeyID: keyID, Source: testSource,
		Curve: v1.Curve_CURVE_SECP256K1, Algo: v1.Algo_ALGO_ECDSA, Sigs: b1,
	}); err != nil {
		t.Fatalf("bundle 1: %v", err)
	}
	rows := dispatchedWindowRows(t, pubkey)
	if len(rows) != 1 || !equalInt64Slice(rows[0].windowEndSeqs, []int64{b1[3].IngestSeq}) {
		t.Fatalf("bundle 1: rows=%d, want the single oldest window at ordinal 4 (%d)", len(rows), b1[3].IngestSeq)
	}

	b2 := realECDSASigs(t, 4)
	if _, _, err := ingestAndDrain(t, s, ctx, pgstore.IngestUpdate{
		Pubkey: pubkey, KeyID: keyID, Source: testSource,
		Curve: v1.Curve_CURVE_SECP256K1, Algo: v1.Algo_ALGO_ECDSA, Sigs: b2,
	}); err != nil {
		t.Fatalf("bundle 2: %v", err)
	}
	rows = dispatchedWindowRows(t, pubkey)
	if len(rows) != 1 {
		t.Fatalf("after bundle 2: %d windowed rows, want 1 (none emits only the oldest window, once)", len(rows))
	}
}

func TestApplyIngestLiveSlideChunksByMessageCap(t *testing.T) {
	reset(t)
	resetSigs(t)
	s := newStore(t)
	ctx := context.Background()
	defer pgstore.SetLiveSlideCapsForTest(1_000_000, 5)()
	seedParam(t, v1.Curve_CURVE_SECP256K1, v1.Algo_ALGO_ECDSA, 4)
	pubkey := []byte("pubkey-slide-msgcap")
	keyID := keyIDOf(t, s, pubkey)

	sigs := realECDSASigs(t, 10)
	if _, _, err := ingestAndDrain(t, s, ctx, pgstore.IngestUpdate{
		Pubkey: pubkey, KeyID: keyID, Source: testSource,
		Curve: v1.Curve_CURVE_SECP256K1, Algo: v1.Algo_ALGO_ECDSA, Sigs: sigs,
	}); err != nil {
		t.Fatalf("apply: %v", err)
	}
	rows := windowedRows(dispatchedWindowRows(t, pubkey))
	want := [][]int64{
		{sigs[3].IngestSeq, sigs[4].IngestSeq},
		{sigs[5].IngestSeq, sigs[6].IngestSeq},
		{sigs[7].IngestSeq, sigs[8].IngestSeq},
		{sigs[9].IngestSeq},
	}
	if len(rows) != len(want) {
		t.Fatalf("windowed rows = %d, want %d (message cap 5 → ≤2 windows/chunk over 7 windows)", len(rows), len(want))
	}
	for i := range want {
		if !equalInt64Slice(rows[i].windowEndSeqs, want[i]) {
			t.Fatalf("chunk %d = %v, want %v", i, rows[i].windowEndSeqs, want[i])
		}
	}
	full := endSeqsForOrdinals(sigs, 4, 10)
	if !equalInt64Slice(concatWindowEndSeqs(rows), full) {
		t.Fatalf("chunk union = %v, want the 7 admitted windows %v", concatWindowEndSeqs(rows), full)
	}
}

func TestApplyIngestLiveSlideChunksByWallCap(t *testing.T) {
	reset(t)
	resetSigs(t)
	s := newStore(t)
	ctx := context.Background()
	defer pgstore.SetLiveSlideCapsForTest(1, 1_000_000_000)()
	seedParam(t, v1.Curve_CURVE_SECP256K1, v1.Algo_ALGO_ECDSA, 4)
	pubkey := []byte("pubkey-slide-wallcap")
	keyID := keyIDOf(t, s, pubkey)

	sigs := realECDSASigs(t, 10)
	if _, _, err := ingestAndDrain(t, s, ctx, pgstore.IngestUpdate{
		Pubkey: pubkey, KeyID: keyID, Source: testSource,
		Curve: v1.Curve_CURVE_SECP256K1, Algo: v1.Algo_ALGO_ECDSA, Sigs: sigs,
	}); err != nil {
		t.Fatalf("apply: %v", err)
	}
	rows := windowedRows(dispatchedWindowRows(t, pubkey))
	want := [][]int64{
		{sigs[3].IngestSeq, sigs[4].IngestSeq, sigs[5].IngestSeq, sigs[6].IngestSeq},
		{sigs[7].IngestSeq, sigs[8].IngestSeq, sigs[9].IngestSeq},
	}
	if len(rows) != len(want) {
		t.Fatalf("windowed rows = %d, want %d (wall cap kWall=4 over 7 windows)", len(rows), len(want))
	}
	for i := range want {
		if len(rows[i].windowEndSeqs) > 4 {
			t.Fatalf("chunk %d has %d windows, exceeds kWall=4", i, len(rows[i].windowEndSeqs))
		}
		if !equalInt64Slice(rows[i].windowEndSeqs, want[i]) {
			t.Fatalf("chunk %d = %v, want %v", i, rows[i].windowEndSeqs, want[i])
		}
	}
	full := endSeqsForOrdinals(sigs, 4, 10)
	if !equalInt64Slice(concatWindowEndSeqs(rows), full) {
		t.Fatalf("chunk union = %v, want the 7 admitted windows %v", concatWindowEndSeqs(rows), full)
	}
}

func TestApplyIngestLiveSlideChunkingExactlyOnceAcrossBundles(t *testing.T) {
	reset(t)
	resetSigs(t)
	s := newStore(t)
	ctx := context.Background()
	defer pgstore.SetLiveSlideCapsForTest(1_000_000, 5)()
	seedParam(t, v1.Curve_CURVE_SECP256K1, v1.Algo_ALGO_ECDSA, 4)
	pubkey := []byte("pubkey-slide-chunk-bundles")
	keyID := keyIDOf(t, s, pubkey)

	b1 := realECDSASigs(t, 6)
	if _, _, err := ingestAndDrain(t, s, ctx, pgstore.IngestUpdate{
		Pubkey: pubkey, KeyID: keyID, Source: testSource,
		Curve: v1.Curve_CURVE_SECP256K1, Algo: v1.Algo_ALGO_ECDSA, Sigs: b1,
	}); err != nil {
		t.Fatalf("bundle 1: %v", err)
	}
	b2 := realECDSASigs(t, 4)
	if _, _, err := ingestAndDrain(t, s, ctx, pgstore.IngestUpdate{
		Pubkey: pubkey, KeyID: keyID, Source: testSource,
		Curve: v1.Curve_CURVE_SECP256K1, Algo: v1.Algo_ALGO_ECDSA, Sigs: b2,
	}); err != nil {
		t.Fatalf("bundle 2: %v", err)
	}
	rows := windowedRows(dispatchedWindowRows(t, pubkey))
	want := []int64{b1[3].IngestSeq, b1[4].IngestSeq, b1[5].IngestSeq, b2[0].IngestSeq, b2[1].IngestSeq, b2[2].IngestSeq, b2[3].IngestSeq}
	if got := concatWindowEndSeqs(rows); !equalInt64Slice(got, want) {
		t.Fatalf("cross-bundle chunk union = %v, want each of ordinals 4..10 exactly once %v", got, want)
	}
	for i, r := range rows {
		if len(r.windowEndSeqs) > 2 {
			t.Fatalf("row %d has %d windows, exceeds the 2-per-chunk the span cap allows", i, len(r.windowEndSeqs))
		}
	}
}

func windowedRows(rows []dispatchedWindowRow) []dispatchedWindowRow {
	var out []dispatchedWindowRow
	for _, r := range rows {
		if len(r.windowEndSeqs) > 0 {
			out = append(out, r)
		}
	}
	return out
}

func concatWindowEndSeqs(rows []dispatchedWindowRow) []int64 {
	var out []int64
	for _, r := range rows {
		out = append(out, r.windowEndSeqs...)
	}
	return out
}

func endSeqsForOrdinals(sigs []pgstore.SigInsert, lo, hi int) []int64 {
	out := make([]int64, 0, hi-lo+1)
	for j := lo; j <= hi; j++ {
		out = append(out, sigs[j-1].IngestSeq)
	}
	return out
}

func equalInt64Slice(a, b []int64) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func TestApplyIngestPooledWindowedUsesDerivedMode(t *testing.T) {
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
	pubkey := []byte("pubkey-pooled-derived")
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

	var pooled []dispatchedWindowRow
	for _, r := range dispatchedWindowRows(t, pubkey) {
		if r.source == "@pooled" {
			pooled = append(pooled, r)
		}
	}
	if len(pooled) != 1 {
		t.Fatalf("@pooled windowed rows = %d, want 1 (one cell N=4)", len(pooled))
	}
	want := []int64{a[3].IngestSeq, b[3].IngestSeq}
	if !equalInt64Slice(pooled[0].windowEndSeqs, want) {
		t.Fatalf("@pooled tile windows = %v, want disjoint merged ordinals 4,8 %v", pooled[0].windowEndSeqs, want)
	}
}
