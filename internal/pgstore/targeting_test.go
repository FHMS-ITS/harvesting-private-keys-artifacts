package pgstore_test

import (
	"context"
	"testing"
	"time"

	"bn/internal/params"
	"bn/internal/pgstore"
	"bn/internal/window"
	v1 "bn/schemas/gen/go/biased_nonces/v1"
)

func enableTargeting(t *testing.T, source, biasType, position string) {
	t.Helper()
	if _, err := pool.Exec(context.Background(), `
		INSERT INTO bn.attack_targeting (source, bias_type, position, enabled, window_mode)
		VALUES ($1,$2,$3,true,'slide')
		ON CONFLICT (source, bias_type, position) DO UPDATE SET enabled=true, window_mode='slide'`,
		source, biasType, position); err != nil {
		t.Fatalf("enableTargeting %s/%s/%s: %v", source, biasType, position, err)
	}
}

func targetingConfig(t *testing.T) *params.Config {
	t.Helper()
	cfg, err := params.LoadBytes([]byte(`{
	  "curves": { "SECP256K1": {
	    "reduction": "bkz", "reduction_params": {"block_size": 20},
	    "algos": {
	      "ECDSA": { "end": {
	        "zero_prefix": {"bias_loss": 2.0, "min_bias": 5},
	        "common_prefix": {"bias_loss": 2.0, "min_bias": 5}
	      } }
	    }
	  } }
	}`))
	if err != nil {
		t.Fatalf("load targeting config: %v", err)
	}
	return cfg
}

func TestTargetingDefaultOffSchedulesNothing(t *testing.T) {
	reset(t)
	s := newBareStore()
	s.UseConfigScheduler(targetingConfig(t))
	if err := s.RefreshTargeting(context.Background()); err != nil {
		t.Fatalf("refresh targeting: %v", err)
	}
	pubkey := []byte("pubkey-targeting-default-off")

	crosses, _, err := ingestAndDrain(t, s, context.Background(), pgstore.IngestUpdate{
		Pubkey: pubkey, KeyID: keyIDOf(t, s, pubkey), Source: testSource,
		Curve: v1.Curve_CURVE_SECP256K1, Algo: v1.Algo_ALGO_ECDSA, Sigs: realECDSASigs(t, 64),
	})
	if err != nil {
		t.Fatalf("ApplyIngest: %v", err)
	}
	if len(crosses) != 0 {
		t.Fatalf("default-off targeting emitted %d crosses, want 0", len(crosses))
	}
	if jobs := dispatchedJobs(t, pubkey); len(jobs) != 0 {
		t.Fatalf("default-off targeting wrote %d outbox jobs, want 0", len(jobs))
	}
	if count, _, _, _ := keyRow(t, pubkey); count != 64 {
		t.Fatalf("per-source count = %d, want 64 (ingest must be unaffected)", count)
	}
}

func protoBiasClass(t *testing.T, p *v1.AttackParam) string {
	t.Helper()
	if p == nil {
		t.Fatal("protoBiasClass: no scheduled param for token")
	}
	bt := int16(p.BiasType)
	bp := int(p.BiasPosition)
	offset := bp > 1000
	switch {
	case bt == 1 && bp == 1:
		return "zero_prefix"
	case bt == 1 && bp == 2:
		return "zero_suffix"
	case bt == 1 && offset:
		return "zero_offset"
	case bt == 2 && bp == 1:
		return "common_prefix"
	case bt == 2 && bp == 2:
		return "common_suffix"
	case bt == 2 && offset:
		return "common_offset"
	default:
		t.Fatalf("protoBiasClass: unknown (bias_type=%d, bias_position=%d)", bt, bp)
		return ""
	}
}

func TestTargetingEnablesOnlyEnabledClass(t *testing.T) {
	reset(t)
	enableTargeting(t, testSource, "zero", "prefix")
	s := newBareStore()
	s.UseConfigScheduler(targetingConfig(t))
	if err := s.RefreshTargeting(context.Background()); err != nil {
		t.Fatalf("refresh targeting: %v", err)
	}
	pubkey := []byte("pubkey-targeting-one-class")

	crossings, _, err := ingestAndDrain(t, s, context.Background(), pgstore.IngestUpdate{
		Pubkey: pubkey, KeyID: keyIDOf(t, s, pubkey), Source: testSource,
		Curve: v1.Curve_CURVE_SECP256K1, Algo: v1.Algo_ALGO_ECDSA, Sigs: realECDSASigs(t, 64),
	})
	if err != nil {
		t.Fatalf("ApplyIngest: %v", err)
	}
	if crossings["zero_prefix"] == 0 {
		t.Fatalf("zero_prefix enabled but not scheduled; crossings=%v", crossings)
	}
	if crossings["common_prefix"] != 0 {
		t.Fatalf("common_prefix NOT enabled but scheduled; crossings=%v", crossings)
	}
}

func TestTargetingGateIsPerSource(t *testing.T) {
	reset(t)
	enableTargeting(t, testSource, "zero", "prefix")
	s := newBareStore()
	s.UseConfigScheduler(targetingConfig(t))
	if err := s.RefreshTargeting(context.Background()); err != nil {
		t.Fatalf("refresh targeting: %v", err)
	}

	enabledPub := []byte("pubkey-targeting-enabled-src")
	enabledCrosses, _, err := ingestAndDrain(t, s, context.Background(), pgstore.IngestUpdate{
		Pubkey: enabledPub, KeyID: keyIDOf(t, s, enabledPub), Source: testSource,
		Curve: v1.Curve_CURVE_SECP256K1, Algo: v1.Algo_ALGO_ECDSA, Sigs: realECDSASigs(t, 64),
	})
	if err != nil {
		t.Fatalf("ApplyIngest enabled source: %v", err)
	}
	if enabledCrosses["zero_prefix"] == 0 {
		t.Fatalf("testSource zero_prefix enabled but not scheduled")
	}

	disabledPub := []byte("pubkey-targeting-disabled-src")
	disabledCrosses, _, err := ingestAndDrain(t, s, context.Background(), pgstore.IngestUpdate{
		Pubkey: disabledPub, KeyID: keyIDOf(t, s, disabledPub), Source: "ethereum",
		Curve: v1.Curve_CURVE_SECP256K1, Algo: v1.Algo_ALGO_ECDSA, Sigs: realECDSASigs(t, 64),
	})
	if err != nil {
		t.Fatalf("ApplyIngest disabled source: %v", err)
	}
	if len(disabledCrosses) != 0 {
		t.Fatalf("ethereum has no targeting rows but scheduled %d crosses", len(disabledCrosses))
	}
}

func TestTargetingPooledUnionAcrossConstituents(t *testing.T) {
	reset(t)
	enableTargeting(t, "ethereum", "zero", "prefix")
	s := newBareStore()
	s.UseConfigScheduler(targetingConfig(t))
	if err := s.RefreshTargeting(context.Background()); err != nil {
		t.Fatalf("refresh targeting: %v", err)
	}
	ctx := context.Background()
	pubkey := []byte("pubkey-targeting-pooled-union")

	keyID := keyIDOf(t, s, pubkey)
	seedSourceSigs(t, keyID, "ethereum", 64)
	if _, err := pool.Exec(ctx,
		`INSERT INTO bn.keys (pubkey, source, curve, algo, signature_count, last_scheduled_signature_count, status)
		 VALUES ($1,'ethereum',1,1,64,64,1)`, pubkey); err != nil {
		t.Fatalf("seed ethereum row: %v", err)
	}

	if _, _, err := ingestAndDrain(t, s, ctx, pgstore.IngestUpdate{
		Pubkey: pubkey, KeyID: keyID, Source: "gnosis",
		Curve: v1.Curve_CURVE_SECP256K1, Algo: v1.Algo_ALGO_ECDSA, Sigs: realECDSASigs(t, 3),
	}); err != nil {
		t.Fatalf("ApplyIngest: %v", err)
	}

	byKey := scheduledParamsByKey(t, pubkey)
	pooledClasses := map[string]bool{}
	gnosisClasses := map[string]bool{}
	for _, r := range dispatchedWindowRows(t, pubkey) {
		for _, id := range r.paramIDs {
			cl := protoBiasClass(t, byKey[id])
			switch r.source {
			case "@pooled":
				pooledClasses[cl] = true
			case "gnosis":
				gnosisClasses[cl] = true
			}
		}
	}
	if !pooledClasses["zero_prefix"] {
		t.Fatalf("@pooled zero_prefix should fire (enabled for constituent ethereum); pooled=%v", pooledClasses)
	}
	if pooledClasses["common_prefix"] {
		t.Fatalf("@pooled common_prefix enabled for NO constituent but fired; pooled=%v", pooledClasses)
	}
	if len(gnosisClasses) != 0 {
		t.Fatalf("gnosis per-source axis has no targeting but scheduled %v", gnosisClasses)
	}
}

func TestTargetingGatesTunedMode(t *testing.T) {
	reset(t)
	offID := seedParam(t, v1.Curve_CURVE_SECP256K1, v1.Algo_ALGO_ECDSA, 5)

	sOff := newBareStore()
	if err := sOff.RefreshTargeting(context.Background()); err != nil {
		t.Fatalf("refresh targeting (off): %v", err)
	}
	offPub := []byte("pubkey-tuned-gate-off")
	offCrosses, _, err := applyDelta(t, sOff, pgstore.IngestUpdate{
		Pubkey: offPub, Source: testSource, Curve: v1.Curve_CURVE_SECP256K1, Algo: v1.Algo_ALGO_ECDSA,
	}, 5)
	if err != nil {
		t.Fatalf("ApplyIngest tuned off: %v", err)
	}
	if len(offCrosses) != 0 {
		t.Fatalf("tuned mode default-off scheduled %d crosses, want 0", len(offCrosses))
	}

	enableTargeting(t, testSource, "zero", "prefix")
	sOn := newBareStore()
	if err := sOn.RefreshTargeting(context.Background()); err != nil {
		t.Fatalf("refresh targeting (on): %v", err)
	}
	onPub := []byte("pubkey-tuned-gate-on")
	if _, _, err = applyDelta(t, sOn, pgstore.IngestUpdate{
		Pubkey: onPub, Source: testSource, Curve: v1.Curve_CURVE_SECP256K1, Algo: v1.Algo_ALGO_ECDSA,
	}, 5); err != nil {
		t.Fatalf("ApplyIngest tuned on: %v", err)
	}
	got := scheduledParamIDs(t, onPub)
	if len(got) != 1 || !got[offID] {
		t.Fatalf("tuned mode enabled: scheduled=%v, want [%s]", got, offID)
	}
}

func TestSetTargetingPersistsAudits(t *testing.T) {
	reset(t)
	s := newBareStore()
	ctx := context.Background()

	for _, enabled := range []bool{true, false, true} {
		if err := s.SetTargeting(ctx, testSource, "zero", "prefix", enabled, "op note"); err != nil {
			t.Fatalf("SetTargeting enabled=%v: %v", enabled, err)
		}
	}

	var enabled bool
	if err := pool.QueryRow(ctx,
		`SELECT enabled FROM bn.attack_targeting WHERE source=$1 AND bias_type='zero' AND position='prefix'`,
		testSource).Scan(&enabled); err != nil {
		t.Fatalf("read state row: %v", err)
	}
	if !enabled {
		t.Fatalf("state row enabled=%v, want true (last write)", enabled)
	}

	rows, err := pool.Query(ctx,
		`SELECT action FROM bn.attack_targeting_log
		 WHERE source=$1 AND bias_type='zero' AND position='prefix' ORDER BY id`, testSource)
	if err != nil {
		t.Fatalf("read audit log: %v", err)
	}
	defer rows.Close()
	var actions []string
	for rows.Next() {
		var a string
		if err := rows.Scan(&a); err != nil {
			t.Fatalf("scan action: %v", err)
		}
		actions = append(actions, a)
	}
	want := []string{"enable", "disable", "enable"}
	if len(actions) != len(want) {
		t.Fatalf("audit actions = %v, want %v", actions, want)
	}
	for i := range want {
		if actions[i] != want[i] {
			t.Fatalf("audit action[%d] = %q, want %q", i, actions[i], want[i])
		}
	}
}

func TestSetTargetingRejectsUnknownVocab(t *testing.T) {
	reset(t)
	s := newBareStore()
	ctx := context.Background()

	if err := s.SetTargeting(ctx, "no-such-source", "zero", "prefix", true, ""); err == nil {
		t.Fatal("SetTargeting unknown source: want error, got nil")
	}
	if err := s.SetTargeting(ctx, testSource, "bogus", "prefix", true, ""); err == nil {
		t.Fatal("SetTargeting unknown bias_type: want error, got nil")
	}
	if err := s.SetTargeting(ctx, testSource, "zero", "middle", true, ""); err == nil {
		t.Fatal("SetTargeting unknown position: want error, got nil")
	}
}

func TestListTargeting(t *testing.T) {
	reset(t)
	s := newBareStore()
	ctx := context.Background()
	if err := s.SetTargeting(ctx, testSource, "zero", "prefix", true, ""); err != nil {
		t.Fatalf("SetTargeting: %v", err)
	}
	if err := s.SetTargeting(ctx, "ethereum", "common", "offset", true, ""); err != nil {
		t.Fatalf("SetTargeting ethereum: %v", err)
	}

	all, err := s.ListTargeting(ctx, "")
	if err != nil {
		t.Fatalf("ListTargeting all: %v", err)
	}
	if len(all) != 2 {
		t.Fatalf("ListTargeting all = %d rows, want 2", len(all))
	}

	filtered, err := s.ListTargeting(ctx, testSource)
	if err != nil {
		t.Fatalf("ListTargeting filtered: %v", err)
	}
	if len(filtered) != 1 || filtered[0].Source != testSource ||
		filtered[0].BiasType != "zero" || filtered[0].Position != "prefix" || !filtered[0].Enabled {
		t.Fatalf("ListTargeting %s = %+v, want one enabled zero/prefix row", testSource, filtered)
	}
}

func TestSetTargetingBatchEnablesProduct(t *testing.T) {
	reset(t)
	s := newBareStore()
	ctx := context.Background()

	if err := s.SetTargetingBatch(ctx,
		[]string{testSource, "ethereum", "gnosis"},
		[]string{"zero"},
		[]string{"prefix", "suffix"},
		true, "batch note", pgstore.WindowPlan{Mode: window.Slide}); err != nil {
		t.Fatalf("SetTargetingBatch: %v", err)
	}

	rows, err := s.ListTargeting(ctx, "")
	if err != nil {
		t.Fatalf("ListTargeting: %v", err)
	}
	got := map[string]bool{}
	for _, r := range rows {
		if r.Enabled {
			got[r.Source+"/"+r.BiasType+"/"+r.Position] = true
		}
	}
	want := []string{
		"test/zero/prefix", "test/zero/suffix",
		"ethereum/zero/prefix", "ethereum/zero/suffix",
		"gnosis/zero/prefix", "gnosis/zero/suffix",
	}
	if len(got) != len(want) {
		t.Fatalf("enabled rows = %d %v, want %d %v", len(got), got, len(want), want)
	}
	for _, w := range want {
		if !got[w] {
			t.Fatalf("missing enabled pair %q; got %v", w, got)
		}
	}
}

func TestSetTargetingBatchAtomicOnBadVocab(t *testing.T) {
	reset(t)
	s := newBareStore()
	ctx := context.Background()

	err := s.SetTargetingBatch(ctx,
		[]string{testSource},
		[]string{"zero"},
		[]string{"prefix", "middle"},
		true, "", pgstore.WindowPlan{Mode: window.Slide})
	if err == nil {
		t.Fatal("SetTargetingBatch with bad position: want error, got nil")
	}
	rows, err := s.ListTargeting(ctx, "")
	if err != nil {
		t.Fatalf("ListTargeting: %v", err)
	}
	if len(rows) != 0 {
		t.Fatalf("bad-vocab batch wrote %d rows, want 0 (all-or-nothing)", len(rows))
	}
}

func TestSetTargetingBatchRollsBackOnUnknownSource(t *testing.T) {
	reset(t)
	s := newBareStore()
	ctx := context.Background()

	err := s.SetTargetingBatch(ctx,
		[]string{testSource, "no-such-source"},
		[]string{"zero"},
		[]string{"prefix"},
		true, "", pgstore.WindowPlan{Mode: window.Slide})
	if err == nil {
		t.Fatal("SetTargetingBatch with unknown source: want error, got nil")
	}
	rows, err := s.ListTargeting(ctx, "")
	if err != nil {
		t.Fatalf("ListTargeting: %v", err)
	}
	if len(rows) != 0 {
		t.Fatalf("unknown-source batch left %d rows (incl. the valid source's), want 0", len(rows))
	}
}

func TestSetTargetingBatchAuditsEveryCombo(t *testing.T) {
	reset(t)
	s := newBareStore()
	ctx := context.Background()

	if err := s.SetTargetingBatch(ctx,
		[]string{testSource, "ethereum"}, []string{"zero"}, []string{"prefix", "suffix"},
		true, "", pgstore.WindowPlan{Mode: window.Slide}); err != nil {
		t.Fatalf("enable batch: %v", err)
	}
	if err := s.SetTargetingBatch(ctx,
		[]string{testSource}, []string{"zero"}, []string{"prefix"},
		false, "", pgstore.WindowPlan{Mode: window.Slide}); err != nil {
		t.Fatalf("disable batch: %v", err)
	}

	counts := map[string]int{}
	rows, err := pool.Query(ctx, `SELECT action, count(*) FROM bn.attack_targeting_log GROUP BY action`)
	if err != nil {
		t.Fatalf("query audit log: %v", err)
	}
	defer rows.Close()
	for rows.Next() {
		var action string
		var n int
		if err := rows.Scan(&action, &n); err != nil {
			t.Fatalf("scan: %v", err)
		}
		counts[action] = n
	}
	if counts["enable"] != 4 {
		t.Fatalf("enable audit rows = %d, want 4 (one per combo)", counts["enable"])
	}
	if counts["disable"] != 1 {
		t.Fatalf("disable audit rows = %d, want 1", counts["disable"])
	}
}

func TestSetTargetingBatchPersistsWindowPlan(t *testing.T) {
	reset(t)
	s := newBareStore()
	ctx := context.Background()

	if err := s.SetTargetingBatch(ctx, []string{testSource}, []string{"zero"}, []string{"prefix"},
		true, "", pgstore.WindowPlan{Mode: window.Step, Stride: 2}); err != nil {
		t.Fatalf("SetTargetingBatch step: %v", err)
	}
	if err := s.SetTargetingBatch(ctx, []string{"ethereum"}, []string{"common"}, []string{"suffix"},
		true, "", pgstore.WindowPlan{Mode: window.Slide}); err != nil {
		t.Fatalf("SetTargetingBatch slide: %v", err)
	}
	if err := s.SetTargetingBatch(ctx, []string{"gnosis"}, []string{"zero"}, []string{"offset"},
		true, "", pgstore.WindowPlan{Mode: window.Tile}); err != nil {
		t.Fatalf("SetTargetingBatch tile: %v", err)
	}

	rows, err := s.ListTargeting(ctx, "")
	if err != nil {
		t.Fatalf("ListTargeting: %v", err)
	}
	got := map[string]pgstore.WindowPlan{}
	for _, r := range rows {
		got[r.Source] = pgstore.WindowPlan{Mode: window.Mode(r.WindowMode), Stride: r.WindowStride}
	}
	if got[testSource] != (pgstore.WindowPlan{Mode: window.Step, Stride: 2}) {
		t.Fatalf("%s plan = %+v, want step stride 2", testSource, got[testSource])
	}
	if got["ethereum"] != (pgstore.WindowPlan{Mode: window.Slide}) {
		t.Fatalf("ethereum plan = %+v, want slide", got["ethereum"])
	}
	if got["gnosis"] != (pgstore.WindowPlan{Mode: window.Tile}) {
		t.Fatalf("gnosis plan = %+v, want tile", got["gnosis"])
	}
}

func TestSetTargetingBatchRejectsBadWindowPlan(t *testing.T) {
	reset(t)
	s := newBareStore()
	ctx := context.Background()
	bad := []pgstore.WindowPlan{
		{Mode: "", Stride: 0},
		{Mode: "spread", Stride: 0},
		{Mode: window.Step, Stride: 0},
		{Mode: window.Step, Stride: 1},
		{Mode: window.Slide, Stride: 2},
		{Mode: window.Tile, Stride: 3},
	}
	for _, p := range bad {
		if err := s.SetTargetingBatch(ctx, []string{testSource}, []string{"zero"}, []string{"prefix"},
			true, "", p); err == nil {
			t.Fatalf("SetTargetingBatch plan %+v: want error, got nil", p)
		}
	}
}

func TestSetTargetingBatchAuditsWindowPlan(t *testing.T) {
	reset(t)
	s := newBareStore()
	ctx := context.Background()
	if err := s.SetTargetingBatch(ctx, []string{testSource}, []string{"zero"}, []string{"prefix"},
		true, "", pgstore.WindowPlan{Mode: window.Step, Stride: 2}); err != nil {
		t.Fatalf("enable: %v", err)
	}
	if err := s.SetTargetingBatch(ctx, []string{testSource}, []string{"zero"}, []string{"prefix"},
		false, "", pgstore.WindowPlan{}); err != nil {
		t.Fatalf("disable: %v", err)
	}

	rows, err := pool.Query(ctx, `
		SELECT action, window_mode, window_stride FROM bn.attack_targeting_log
		WHERE source=$1 AND bias_type='zero' AND position='prefix' ORDER BY id`, testSource)
	if err != nil {
		t.Fatalf("query audit log: %v", err)
	}
	defer rows.Close()
	type logRow struct {
		action string
		mode   *string
		stride *int
	}
	var got []logRow
	for rows.Next() {
		var r logRow
		if err := rows.Scan(&r.action, &r.mode, &r.stride); err != nil {
			t.Fatalf("scan: %v", err)
		}
		got = append(got, r)
	}
	if len(got) != 2 {
		t.Fatalf("audit rows = %d, want 2 (enable, disable)", len(got))
	}
	if got[0].action != "enable" || got[0].mode == nil || *got[0].mode != "step" ||
		got[0].stride == nil || *got[0].stride != 2 {
		t.Fatalf("enable audit = %+v, want enable/mode=step/stride=2", got[0])
	}
	if got[1].action != "disable" || got[1].mode != nil || got[1].stride != nil {
		t.Fatalf("disable audit = %+v, want disable/NULL/NULL", got[1])
	}
}

func TestTargetingDoorbellRefreshesSnapshot(t *testing.T) {
	reset(t)
	ctx := context.Background()

	sched := newBareStore()
	sched.UseConfigScheduler(targetingConfig(t))
	if err := sched.RefreshTargeting(ctx); err != nil {
		t.Fatalf("initial refresh: %v", err)
	}
	listener, err := sched.ListenTargeting(ctx, discardLogger())
	if err != nil {
		t.Fatalf("listen targeting: %v", err)
	}
	defer listener.Close()

	offPub := []byte("pubkey-listener-before")
	offCrossings, _, err := ingestAndDrain(t, sched, ctx, pgstore.IngestUpdate{
		Pubkey: offPub, KeyID: keyIDOf(t, sched, offPub), Source: testSource,
		Curve: v1.Curve_CURVE_SECP256K1, Algo: v1.Algo_ALGO_ECDSA, Sigs: realECDSASigs(t, 64),
	})
	if err != nil {
		t.Fatalf("ApplyIngest before: %v", err)
	}
	if len(offCrossings) != 0 {
		t.Fatalf("before NOTIFY: scheduled %v crossings, want none", offCrossings)
	}

	cmd := newBareStore()
	if err := cmd.SetTargeting(ctx, testSource, "zero", "prefix", true, "enable via cmd"); err != nil {
		t.Fatalf("SetTargeting: %v", err)
	}

	if !recvWake(t, listener.C(), 5*time.Second) {
		t.Fatal("listener did not wake on NOTIFY")
	}
	if err := sched.RefreshTargeting(ctx); err != nil {
		t.Fatalf("refresh after NOTIFY: %v", err)
	}

	onPub := []byte("pubkey-listener-after")
	onCrossings, _, err := ingestAndDrain(t, sched, ctx, pgstore.IngestUpdate{
		Pubkey: onPub, KeyID: keyIDOf(t, sched, onPub), Source: testSource,
		Curve: v1.Curve_CURVE_SECP256K1, Algo: v1.Algo_ALGO_ECDSA, Sigs: realECDSASigs(t, 64),
	})
	if err != nil {
		t.Fatalf("ApplyIngest after: %v", err)
	}
	if onCrossings["zero_prefix"] == 0 {
		t.Fatalf("after NOTIFY+refresh: zero_prefix not scheduled; got %v", onCrossings)
	}
}
