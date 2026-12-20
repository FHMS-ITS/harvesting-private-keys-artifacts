package pg_test

import (
	"context"
	"crypto/rand"
	"fmt"
	"os"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5/pgxpool"

	"bn/internal/dbtest"
	"bn/internal/migrations/pg"
	"bn/internal/pgstore"
)

var (
	pgURL string
	pool  *pgxpool.Pool
)

func TestMain(m *testing.M) {
	ctx := context.Background()
	url, terminate, err := dbtest.StartPostgres(ctx)
	if err != nil {
		fmt.Fprintln(os.Stderr, "dbtest:", err)
		os.Exit(1)
	}
	code := run(ctx, url, m)
	if err := terminate(ctx); err != nil {
		fmt.Fprintln(os.Stderr, "terminate:", err)
	}
	os.Exit(code)
}

func run(ctx context.Context, url string, m *testing.M) int {
	pgURL = url
	p, err := pgxpool.New(ctx, url)
	if err != nil {
		fmt.Fprintln(os.Stderr, "open pool:", err)
		return 1
	}
	defer p.Close()
	pool = p
	return m.Run()
}

func schemaExists(t *testing.T) bool {
	t.Helper()
	var exists bool
	if err := pool.QueryRow(context.Background(),
		"SELECT exists(SELECT 1 FROM information_schema.schemata WHERE schema_name='bn')").
		Scan(&exists); err != nil {
		t.Fatalf("check schema: %v", err)
	}
	return exists
}

func relExists(t *testing.T, qualified string) bool {
	t.Helper()
	var oid *string
	if err := pool.QueryRow(context.Background(),
		"SELECT to_regclass($1)::text", qualified).Scan(&oid); err != nil {
		t.Fatalf("to_regclass %s: %v", qualified, err)
	}
	return oid != nil
}

func colExists(t *testing.T, schema, table, column string) bool {
	t.Helper()
	var exists bool
	if err := pool.QueryRow(context.Background(), `
		SELECT exists(
		  SELECT 1 FROM information_schema.columns
		   WHERE table_schema=$1 AND table_name=$2 AND column_name=$3)`,
		schema, table, column).Scan(&exists); err != nil {
		t.Fatalf("colExists %s.%s.%s: %v", schema, table, column, err)
	}
	return exists
}

func registryStateSingleton(t *testing.T) (needsRebuild, running bool, hostBootID string) {
	t.Helper()
	if err := pool.QueryRow(context.Background(),
		"SELECT needs_rebuild, running, host_boot_id FROM bn.registry_state WHERE singleton").
		Scan(&needsRebuild, &running, &hostBootID); err != nil {
		t.Fatalf("read bn.registry_state singleton: %v", err)
	}
	return needsRebuild, running, hostBootID
}

func keysStatusCheckDef(t *testing.T) string {
	t.Helper()
	var def string
	if err := pool.QueryRow(context.Background(),
		`SELECT pg_get_constraintdef(oid) FROM pg_constraint
		  WHERE conname = 'keys_status_chk' AND conrelid = 'bn.keys'::regclass`).
		Scan(&def); err != nil {
		t.Fatalf("read keys_status_chk def: %v", err)
	}
	return def
}

func keyBreakClassCheckDef(t *testing.T) string {
	t.Helper()
	var def string
	if err := pool.QueryRow(context.Background(),
		`SELECT pg_get_constraintdef(oid) FROM pg_constraint
		  WHERE conname = 'key_break_class_class_chk' AND conrelid = 'bn.key_break_class'::regclass`).
		Scan(&def); err != nil {
		t.Fatalf("read key_break_class_class_chk def: %v", err)
	}
	return def
}

func windowModeCheckDef(t *testing.T, conname, rel string) string {
	t.Helper()
	var def string
	if err := pool.QueryRow(context.Background(),
		`SELECT pg_get_constraintdef(oid) FROM pg_constraint
		  WHERE conname = $1 AND conrelid = $2::regclass`, conname, rel).
		Scan(&def); err != nil {
		t.Fatalf("read %s def on %s: %v", conname, rel, err)
	}
	return def
}

func outboxAutovacuumTuned(t *testing.T) bool {
	t.Helper()
	var tuned bool
	if err := pool.QueryRow(context.Background(),
		`SELECT coalesce('autovacuum_vacuum_threshold=1000' = ANY(reloptions), false)
		   FROM pg_class WHERE oid = 'bn.attack_outbox'::regclass`).Scan(&tuned); err != nil {
		t.Fatalf("read attack_outbox reloptions: %v", err)
	}
	return tuned
}

func outboxReloptionCount(t *testing.T) int {
	t.Helper()
	var n int
	if err := pool.QueryRow(context.Background(),
		`SELECT coalesce(cardinality(reloptions), 0)
		   FROM pg_class WHERE oid = 'bn.attack_outbox'::regclass`).Scan(&n); err != nil {
		t.Fatalf("read attack_outbox reloptions cardinality: %v", err)
	}
	return n
}

func pendingScheduleTuned(t *testing.T) bool {
	t.Helper()
	var tuned bool
	if err := pool.QueryRow(context.Background(),
		`SELECT coalesce('autovacuum_vacuum_threshold=1000' = ANY(reloptions), false)
		    AND coalesce('fillfactor=70' = ANY(reloptions), false)
		   FROM pg_class WHERE oid = 'bn.pending_schedule'::regclass`).Scan(&tuned); err != nil {
		t.Fatalf("read pending_schedule reloptions: %v", err)
	}
	return tuned
}

func pendingScheduleReloptionCount(t *testing.T) int {
	t.Helper()
	var n int
	if err := pool.QueryRow(context.Background(),
		`SELECT coalesce(cardinality(reloptions), 0)
		   FROM pg_class WHERE oid = 'bn.pending_schedule'::regclass`).Scan(&n); err != nil {
		t.Fatalf("read pending_schedule reloptions cardinality: %v", err)
	}
	return n
}

func pendingScheduleVacuumTruncateOff(t *testing.T) bool {
	t.Helper()
	var off bool
	if err := pool.QueryRow(context.Background(),
		`SELECT coalesce('vacuum_truncate=off' = ANY(reloptions), false)
		   FROM pg_class WHERE oid = 'bn.pending_schedule'::regclass`).Scan(&off); err != nil {
		t.Fatalf("read pending_schedule vacuum_truncate: %v", err)
	}
	return off
}

func keysPartitionVacuumTruncateOff(t *testing.T) bool {
	t.Helper()
	var off bool
	if err := pool.QueryRow(context.Background(),
		`SELECT coalesce('vacuum_truncate=off' = ANY(reloptions), false)
		   FROM pg_class WHERE oid = 'bn.keys_0'::regclass`).Scan(&off); err != nil {
		t.Fatalf("read keys_0 vacuum_truncate: %v", err)
	}
	return off
}

func signaturesPartitionAnalyzeTuned(t *testing.T) bool {
	t.Helper()
	var tuned bool
	if err := pool.QueryRow(context.Background(),
		`SELECT coalesce('autovacuum_analyze_threshold=50000' = ANY(reloptions), false)
		   FROM pg_class WHERE oid = 'bn.signatures_0'::regclass`).Scan(&tuned); err != nil {
		t.Fatalf("read signatures_0 reloptions: %v", err)
	}
	return tuned
}

func signaturesKeyIdStatsTarget(t *testing.T) int {
	t.Helper()
	var target int
	if err := pool.QueryRow(context.Background(),
		`SELECT coalesce(attstattarget, -1) FROM pg_attribute
		   WHERE attrelid = 'bn.signatures_0'::regclass AND attname = 'key_id'`).Scan(&target); err != nil {
		t.Fatalf("read signatures_0.key_id attstattarget: %v", err)
	}
	return target
}

var registry0013Rels = []string{"bn.nonce_seen", "bn.nonce_seen_0", "bn.pending_reuse", "bn.registry_seed"}

var registry0013RelsAtHead = []string{"bn.pending_reuse"}

var pubkeyIdx0014 = "bn.idx_nonce_reuse_members_pubkey"

var detector0015Rels = []string{"bn.idx_signatures_r", "bn.idx_signatures_received_at", "bn.reuse_cursor"}

var analysis0018Rels = []string{"bn.analysis_nonce", "bn.pending_analysis"}

var analysis0020Rels = []string{"bn.analysis_bias", "bn.analysis_signature_bias"}

var analysis0021Rels = []string{"bn.analysis_correlation", "bn.analysis_correlation_key"}

func TestMigrateApplyRollback(t *testing.T) {
	ctx := context.Background()
	if err := pg.Up(ctx, pgURL); err != nil {
		t.Fatalf("up: %v", err)
	}
	if !schemaExists(t) {
		t.Fatal("schema bn absent after up")
	}
	for _, rel := range append([]string{pubkeyIdx0014}, registry0013RelsAtHead...) {
		if !relExists(t, rel) {
			t.Fatalf("%s absent after up; its Up did not create it", rel)
		}
	}
	for _, rel := range detector0015Rels {
		if relExists(t, rel) {
			t.Fatalf("%s still present after full up; migration 0015 did not drop it", rel)
		}
	}
	for _, rel := range analysis0018Rels {
		if relExists(t, rel) {
			t.Fatalf("%s present after full up; migration 0039 did not drop it", rel)
		}
	}
	if relExists(t, "bn.sweep_attempts") {
		t.Fatal("bn.sweep_attempts still present after full up; migration 0019 did not drop it")
	}
	if relExists(t, "bn.sweeps") {
		t.Fatal("bn.sweeps still present after full up; migration 0028 did not drop it")
	}
	if relExists(t, "bn.sweep_jobs") {
		t.Fatal("bn.sweep_jobs still present after full up; migration 0028 did not drop it")
	}
	if relExists(t, "bn.attempts") {
		t.Fatal("bn.attempts still present after full up; migration 0043 did not drop it")
	}
	for _, rel := range analysis0020Rels {
		if relExists(t, rel) {
			t.Fatalf("%s present after full up; migration 0039 did not drop it", rel)
		}
	}
	for _, rel := range analysis0021Rels {
		if relExists(t, rel) {
			t.Fatalf("%s present after full up; migration 0039 did not drop it", rel)
		}
	}
	if relExists(t, "bn.attack_outbox") {
		t.Fatal("bn.attack_outbox present after up; migration 0036 did not drop it")
	}
	if relExists(t, "bn.pending_jobs") {
		t.Fatal("bn.pending_jobs present after up; migration 0037 did not drop it")
	}
	if !relExists(t, "bn.source_stats") {
		t.Fatal("bn.source_stats absent after up; migration 0024 did not create it")
	}
	if !relExists(t, "bn.registry_state") {
		t.Fatal("bn.registry_state absent after up; migration 0041 did not create it")
	}
	if needsRebuild, running, bootID := registryStateSingleton(t); !needsRebuild || running || bootID != "" {
		t.Fatalf("bn.registry_state seeded {needs_rebuild:%v running:%v host_boot_id:%q}, "+
			"want {true false \"\"} (a fresh migration has proven nothing)",
			needsRebuild, running, bootID)
	}
	for _, rel := range []string{"bn.nonce_seen", "bn.nonce_seen_0", "bn.nonce_seen_127"} {
		if relExists(t, rel) {
			t.Fatalf("%s present after up; migration 0042 did not drop it", rel)
		}
	}
	if !colExists(t, "bn", "attack_targeting", "window_mode") {
		t.Fatal("bn.attack_targeting.window_mode absent after up; migration 0026 did not add it")
	}
	if colExists(t, "bn", "attack_targeting", "window_budget") {
		t.Fatal("bn.attack_targeting.window_budget present after up; migration 0026 did not drop it")
	}
	if !relExists(t, "bn.schedule_cursor") {
		t.Fatal("bn.schedule_cursor absent after up; migration 0027 did not rename the cursor table")
	}
	if relExists(t, "bn.schedule_backfill_cursor") {
		t.Fatal("bn.schedule_backfill_cursor present after up; migration 0027 did not rename it away")
	}
	if !relExists(t, "bn.idx_signatures_key_source_seq") {
		t.Fatal("bn.idx_signatures_key_source_seq absent after up; migration 0029 did not create it")
	}
	if !relExists(t, "bn.pending_schedule") {
		t.Fatal("bn.pending_schedule absent after up; migration 0032 did not create it")
	}
	if !relExists(t, "bn.idx_pending_schedule_shard") {
		t.Fatal("bn.idx_pending_schedule_shard absent after up; migration 0033 did not create it")
	}
	if !colExists(t, "bn", "pending_schedule", "claimed_at") || !colExists(t, "bn", "keys", "dispatched_through_seq") {
		t.Fatal("dispatch lease/cursor columns absent after up; migration 0034 did not add them")
	}
	if !relExists(t, "bn.idx_signatures_key_seq") {
		t.Fatal("bn.idx_signatures_key_seq absent after up; migration 0035 did not create it")
	}
	if !relExists(t, "bn.key_break_class") {
		t.Fatal("bn.key_break_class absent after up; migration 0038 did not create it")
	}
	if relExists(t, "bn.recoveries") {
		t.Fatal("bn.recoveries present after up; migration 0040 did not drop it")
	}
	if def := keysStatusCheckDef(t); strings.Contains(def, "7") {
		t.Fatalf("keys_status_chk still admits pre-collapse codes after full up (%q); migration 0040 did not tighten it to IN (1, 2)", def)
	}
	if !relExists(t, "bn.cross_key_member") {
		t.Fatal("bn.cross_key_member absent after up; migration 0047 did not create it")
	}
	if def := reuseMembersPubkeyIndexDef(t); !strings.Contains(def, "(pubkey, curve, r)") {
		t.Fatalf("idx_nonce_reuse_members_pubkey is not the covering (pubkey, curve, r) after full up (%q); migration 0046 did not extend it", def)
	}
	if relExists(t, "bn.registry_seed") {
		t.Fatal("bn.registry_seed still present after full up; migration 0048 did not drop it")
	}
	if !relExists(t, "bn.reuse_solver_state") {
		t.Fatal("bn.reuse_solver_state absent after up; migration 0049 did not create it")
	}
	if !signaturesPartitionAnalyzeTuned(t) {
		t.Fatal("bn.signatures partitions' analyze reloptions absent after full up; migration 0050 did not set them")
	}
	if target := signaturesKeyIdStatsTarget(t); target != 10 {
		t.Fatalf("bn.signatures_0.key_id statistics target = %d after full up, want 10; migration 0050 did not set it", target)
	}
	if !pendingScheduleVacuumTruncateOff(t) || !keysPartitionVacuumTruncateOff(t) {
		t.Fatal("vacuum_truncate not off after full up; migration 0051 did not set it on pending_schedule + keys leaves")
	}
	windowModeChecks := []struct{ con, rel string }{
		{"attack_targeting_window_mode_chk", "bn.attack_targeting"},
		{"schedule_coverage_window_mode_check", "bn.schedule_coverage"},
	}
	for _, c := range windowModeChecks {
		if def := windowModeCheckDef(t, c.con, c.rel); !strings.Contains(def, "tilehalf") {
			t.Fatalf("%s does not admit 'tilehalf' after full up (%q); migration 0054 did not widen it", c.con, def)
		}
	}
	if err := pg.Down(ctx, pgURL); err != nil {
		t.Fatalf("down 0054: %v", err)
	}
	for _, c := range windowModeChecks {
		if def := windowModeCheckDef(t, c.con, c.rel); strings.Contains(def, "tilehalf") {
			t.Fatalf("%s still admits 'tilehalf' after rolling back 0054 (%q); its Down did not narrow it", c.con, def)
		}
	}
	if def := keyBreakClassCheckDef(t); !strings.Contains(def, "9") {
		t.Fatalf("key_break_class_class_chk does not admit the small_privatekey code after full up (%q); migration 0053 did not widen it to 1..9", def)
	}
	if err := pg.Down(ctx, pgURL); err != nil {
		t.Fatalf("down 0053: %v", err)
	}
	if def := keyBreakClassCheckDef(t); strings.Contains(def, "9") {
		t.Fatalf("key_break_class_class_chk still admits 9 after rolling back 0053 (%q); its Down did not narrow it to 1..8", def)
	}
	if !relExists(t, "bn.schedule_coverage") {
		t.Fatal("bn.schedule_coverage absent after full up; migration 0052 did not create it")
	}
	if err := pg.Down(ctx, pgURL); err != nil {
		t.Fatalf("down 0052: %v", err)
	}
	if relExists(t, "bn.schedule_coverage") {
		t.Fatal("bn.schedule_coverage still present after rolling back 0052; its Down did not drop it")
	}
	if err := pg.Down(ctx, pgURL); err != nil {
		t.Fatalf("down 0051: %v", err)
	}
	if pendingScheduleVacuumTruncateOff(t) || keysPartitionVacuumTruncateOff(t) {
		t.Fatal("vacuum_truncate still off after rolling back 0051; its Down did not RESET it on pending_schedule/keys leaves")
	}
	if err := pg.Down(ctx, pgURL); err != nil {
		t.Fatalf("down 0050: %v", err)
	}
	if signaturesPartitionAnalyzeTuned(t) {
		t.Fatal("bn.signatures partitions still carry analyze reloptions after rolling back 0050; its Down did not RESET them")
	}
	if target := signaturesKeyIdStatsTarget(t); target != -1 {
		t.Fatalf("bn.signatures_0.key_id statistics target = %d after rolling back 0050, want -1 (default); its Down did not RESET it", target)
	}
	if err := pg.Down(ctx, pgURL); err != nil {
		t.Fatalf("down 0049: %v", err)
	}
	if relExists(t, "bn.reuse_solver_state") {
		t.Fatal("bn.reuse_solver_state still present after rolling back 0049; its Down did not drop it")
	}
	if err := pg.Down(ctx, pgURL); err != nil {
		t.Fatalf("down 0048: %v", err)
	}
	if !relExists(t, "bn.registry_seed") {
		t.Fatal("bn.registry_seed absent after rolling back 0048; its Down does not recreate it")
	}
	if err := pg.Down(ctx, pgURL); err != nil {
		t.Fatalf("down 0047: %v", err)
	}
	if relExists(t, "bn.cross_key_member") {
		t.Fatal("bn.cross_key_member still present after rolling back 0047; its Down did not drop it")
	}
	if err := pg.Down(ctx, pgURL); err != nil {
		t.Fatalf("down 0046: %v", err)
	}
	if def := reuseMembersPubkeyIndexDef(t); strings.Contains(def, "curve") {
		t.Fatalf("idx_nonce_reuse_members_pubkey still covering after rolling back 0046 (%q); its Down did not revert to (pubkey)", def)
	}
	if def := keyBreakClassCheckDef(t); !strings.Contains(def, "8") {
		t.Fatalf("key_break_class_class_chk does not admit k==qx/qy codes after full up (%q); migration 0045 did not widen it to 1..8", def)
	}
	if err := pg.Down(ctx, pgURL); err != nil {
		t.Fatalf("down 0045: %v", err)
	}
	if def := keyBreakClassCheckDef(t); strings.Contains(def, "8") {
		t.Fatalf("key_break_class_class_chk still admits 8 after rolling back 0045 (%q); its Down did not narrow it to 1..6", def)
	}

	if !pendingScheduleTuned(t) {
		t.Fatal("bn.pending_schedule autovacuum/fillfactor reloptions absent after full up; migration 0044 did not set them")
	}
	if n := pendingScheduleReloptionCount(t); n != 4 {
		t.Fatalf("bn.pending_schedule has %d reloptions after full up, want 4 (0044's three autovacuum params + fillfactor)", n)
	}
	if err := pg.Down(ctx, pgURL); err != nil {
		t.Fatalf("down 0044: %v", err)
	}
	if pendingScheduleTuned(t) {
		t.Fatal("bn.pending_schedule reloptions still tuned after rolling back 0044; its Down did not RESET them")
	}
	if n := pendingScheduleReloptionCount(t); n != 0 {
		t.Fatalf("bn.pending_schedule has %d reloptions after rolling back 0044, want 0 (Down must RESET all)", n)
	}
	if err := pg.Down(ctx, pgURL); err != nil {
		t.Fatalf("down 0043: %v", err)
	}
	for _, rel := range []string{"bn.attempts", "bn.attempts_0", "bn.attempts_63"} {
		if !relExists(t, rel) {
			t.Fatalf("%s absent after rolling back 0043; its Down is not a clean inverse", rel)
		}
	}
	if !colExists(t, "bn", "attempts", "winning_offset") {
		t.Fatal("bn.attempts.winning_offset absent after rolling back 0043; its Down did not restore the HEAD shape")
	}
	if err := pg.Down(ctx, pgURL); err != nil {
		t.Fatalf("down 0042: %v", err)
	}
	for _, rel := range []string{"bn.nonce_seen", "bn.nonce_seen_0", "bn.nonce_seen_127"} {
		if !relExists(t, rel) {
			t.Fatalf("%s absent after rolling back 0042; its Down is not a clean inverse", rel)
		}
	}
	if err := pg.Down(ctx, pgURL); err != nil {
		t.Fatalf("down 0041: %v", err)
	}
	if relExists(t, "bn.registry_state") {
		t.Fatal("bn.registry_state present after rolling back 0041; its Down did not drop the table")
	}
	if err := pg.Down(ctx, pgURL); err != nil {
		t.Fatalf("down 0040: %v", err)
	}
	if !relExists(t, "bn.recoveries") {
		t.Fatal("bn.recoveries absent after rolling back 0040; its Down did not recreate the table")
	}
	if def := keysStatusCheckDef(t); !strings.Contains(def, "7") {
		t.Fatalf("keys_status_chk not widened after rolling back 0040 (%q); its Down did not restore the seven codes", def)
	}
	if err := pg.Down(ctx, pgURL); err != nil {
		t.Fatalf("down 0039: %v", err)
	}
	for _, rel := range append(append(append([]string{}, analysis0018Rels...), analysis0020Rels...), analysis0021Rels...) {
		if !relExists(t, rel) {
			t.Fatalf("%s absent after rolling back 0039; its Down did not recreate it", rel)
		}
	}
	if err := pg.Down(ctx, pgURL); err != nil {
		t.Fatalf("down 0038: %v", err)
	}
	if relExists(t, "bn.key_break_class") {
		t.Fatal("bn.key_break_class still present after rolling back 0038; its Down did not drop it")
	}
	if err := pg.Down(ctx, pgURL); err != nil {
		t.Fatalf("down 0037: %v", err)
	}
	if !relExists(t, "bn.pending_jobs") {
		t.Fatal("bn.pending_jobs absent after rolling back 0037; its Down did not recreate the table")
	}
	if !relExists(t, "bn.idx_pending_jobs_origin") {
		t.Fatal("bn.idx_pending_jobs_origin absent after rolling back 0037; its Down did not restore the index")
	}
	if err := pg.Down(ctx, pgURL); err != nil {
		t.Fatalf("down 0036: %v", err)
	}
	if !relExists(t, "bn.attack_outbox") {
		t.Fatal("bn.attack_outbox absent after rolling back 0036; its Down did not recreate the table")
	}
	if !colExists(t, "bn", "attack_outbox", "window_end_seqs") {
		t.Fatal("bn.attack_outbox.window_end_seqs absent after rolling back 0036; its Down did not restore the 0022 column")
	}
	if !relExists(t, "bn.idx_attack_outbox_shard") {
		t.Fatal("bn.idx_attack_outbox_shard absent after rolling back 0036; its Down did not restore the 0030 shard index")
	}
	if !outboxAutovacuumTuned(t) {
		t.Fatal("bn.attack_outbox autovacuum reloptions absent after rolling back 0036; its Down did not restore the 0031 params")
	}
	if n := outboxReloptionCount(t); n != 3 {
		t.Fatalf("bn.attack_outbox has %d reloptions after rolling back 0036, want 3 (all of 0031's params restored)", n)
	}
	if err := pg.Down(ctx, pgURL); err != nil {
		t.Fatalf("down 0035: %v", err)
	}
	if relExists(t, "bn.idx_signatures_key_seq") {
		t.Fatal("bn.idx_signatures_key_seq still present after rolling back 0035; its Down did not drop the index")
	}
	if err := pg.Down(ctx, pgURL); err != nil {
		t.Fatalf("down 0034: %v", err)
	}
	if colExists(t, "bn", "pending_schedule", "claimed_at") || colExists(t, "bn", "keys", "dispatched_through_seq") {
		t.Fatal("dispatch lease/cursor columns still present after rolling back 0034; its Down did not drop them")
	}
	if err := pg.Down(ctx, pgURL); err != nil {
		t.Fatalf("down 0033: %v", err)
	}
	if relExists(t, "bn.idx_pending_schedule_shard") {
		t.Fatal("bn.idx_pending_schedule_shard still present after rolling back 0033; its Down did not drop the index")
	}
	if err := pg.Down(ctx, pgURL); err != nil {
		t.Fatalf("down 0032: %v", err)
	}
	if relExists(t, "bn.pending_schedule") {
		t.Fatal("bn.pending_schedule still present after rolling back 0032; its Down is not a clean inverse")
	}
	if err := pg.Down(ctx, pgURL); err != nil {
		t.Fatalf("down 0031: %v", err)
	}
	if outboxAutovacuumTuned(t) {
		t.Fatal("bn.attack_outbox autovacuum reloptions still present after rolling back 0031; its Down did not RESET them")
	}
	if n := outboxReloptionCount(t); n != 0 {
		t.Fatalf("bn.attack_outbox has %d reloptions after rolling back 0031, want 0 (Down must RESET all)", n)
	}
	if err := pg.Down(ctx, pgURL); err != nil {
		t.Fatalf("down 0030: %v", err)
	}
	if relExists(t, "bn.idx_attack_outbox_shard") {
		t.Fatal("bn.idx_attack_outbox_shard still present after rolling back 0030; its Down did not drop the index")
	}
	if err := pg.Down(ctx, pgURL); err != nil {
		t.Fatalf("down 0029: %v", err)
	}
	if relExists(t, "bn.idx_signatures_key_source_seq") {
		t.Fatal("bn.idx_signatures_key_source_seq still present after rolling back 0029; its Down did not drop the index")
	}
	if err := pg.Down(ctx, pgURL); err != nil {
		t.Fatalf("down 0028: %v", err)
	}
	if !relExists(t, "bn.sweeps") || !relExists(t, "bn.sweep_jobs") {
		t.Fatal("bn.sweeps/bn.sweep_jobs absent after rolling back 0028; its Down does not recreate the registry")
	}
	if err := pg.Down(ctx, pgURL); err != nil {
		t.Fatalf("down 0027: %v", err)
	}
	if relExists(t, "bn.schedule_cursor") {
		t.Fatal("bn.schedule_cursor still present after rolling back 0027; the rename Down is not a clean inverse")
	}
	if !relExists(t, "bn.schedule_backfill_cursor") {
		t.Fatal("bn.schedule_backfill_cursor absent after rolling back 0027; the rename Down did not restore the 0017 name")
	}
	if err := pg.Down(ctx, pgURL); err != nil {
		t.Fatalf("down 0026: %v", err)
	}
	if colExists(t, "bn", "attack_targeting", "window_mode") {
		t.Fatal("bn.attack_targeting.window_mode still present after rolling back 0026; its Down is not a clean inverse")
	}
	if err := pg.Down(ctx, pgURL); err != nil {
		t.Fatalf("down 0025: %v", err)
	}
	if colExists(t, "bn", "attack_targeting", "window_stride") {
		t.Fatal("bn.attack_targeting.window_stride still present after rolling back 0025; its Down is not a clean inverse")
	}
	if err := pg.Down(ctx, pgURL); err != nil {
		t.Fatalf("down 0024: %v", err)
	}
	if relExists(t, "bn.source_stats") {
		t.Fatal("bn.source_stats still present after rolling back 0024; its Down is not a clean inverse")
	}
	if err := pg.Down(ctx, pgURL); err != nil {
		t.Fatalf("down 0023: %v", err)
	}
	if err := pg.Down(ctx, pgURL); err != nil {
		t.Fatalf("down 0022: %v", err)
	}
	if colExists(t, "bn", "attack_outbox", "window_end_seqs") {
		t.Fatal("bn.attack_outbox.window_end_seqs still present after rolling back 0022; its Down is not a clean inverse")
	}
	if err := pg.Down(ctx, pgURL); err != nil {
		t.Fatalf("down 0021: %v", err)
	}
	for _, rel := range analysis0021Rels {
		if relExists(t, rel) {
			t.Fatalf("%s still present after rolling back 0021; its Down is not a clean inverse", rel)
		}
	}
	if err := pg.Down(ctx, pgURL); err != nil {
		t.Fatalf("down 0020: %v", err)
	}
	for _, rel := range analysis0020Rels {
		if relExists(t, rel) {
			t.Fatalf("%s still present after rolling back 0020; its Down is not a clean inverse", rel)
		}
	}
	if err := pg.Down(ctx, pgURL); err != nil {
		t.Fatalf("down 0019: %v", err)
	}
	if !relExists(t, "bn.sweep_attempts") {
		t.Fatal("bn.sweep_attempts absent after rolling back 0019; its Down does not recreate it")
	}
	if colExists(t, "bn", "attempts", "winning_offset") {
		t.Fatal("bn.attempts.winning_offset still present after rolling back 0019")
	}
	if colExists(t, "bn", "attempts", "reductions") {
		t.Fatal("bn.attempts.reductions still present after rolling back 0019")
	}
	if err := pg.Down(ctx, pgURL); err != nil {
		t.Fatalf("down 0018: %v", err)
	}
	for _, rel := range analysis0018Rels {
		if relExists(t, rel) {
			t.Fatalf("%s still present after rolling back 0018; its Down is not a clean inverse", rel)
		}
	}
	if err := pg.Down(ctx, pgURL); err != nil {
		t.Fatalf("down 0017: %v", err)
	}
	if relExists(t, "bn.schedule_backfill_cursor") {
		t.Fatal("bn.schedule_backfill_cursor still present after rolling back 0017")
	}
	if err := pg.Down(ctx, pgURL); err != nil {
		t.Fatalf("down 0016: %v", err)
	}
	if relExists(t, "bn.attack_targeting") {
		t.Fatal("bn.attack_targeting still present after rolling back 0016")
	}
	if !schemaExists(t) {
		t.Fatal("schema bn absent after rolling back 0016/0017/0018")
	}
	if err := pg.Down(ctx, pgURL); err != nil {
		t.Fatalf("down 0015: %v", err)
	}
	if !schemaExists(t) {
		t.Fatal("schema bn absent after rolling back only 0015")
	}
	for _, rel := range detector0015Rels {
		if !relExists(t, rel) {
			t.Fatalf("%s absent after rolling back 0015; its Down does not recreate it", rel)
		}
	}
	if err := pg.Down(ctx, pgURL); err != nil {
		t.Fatalf("down 0014: %v", err)
	}
	if !schemaExists(t) {
		t.Fatal("schema bn absent after rolling back only 0014")
	}
	if relExists(t, pubkeyIdx0014) {
		t.Fatalf("%s still present after rolling back 0014; its Down is not a clean inverse", pubkeyIdx0014)
	}
	if err := pg.Down(ctx, pgURL); err != nil {
		t.Fatalf("down 0013: %v", err)
	}
	if !schemaExists(t) {
		t.Fatal("schema bn absent after rolling back only 0013")
	}
	for _, rel := range registry0013Rels {
		if relExists(t, rel) {
			t.Fatalf("%s still present after rolling back 0013; its Down is not a clean inverse", rel)
		}
	}
	if err := pg.Down(ctx, pgURL); err != nil {
		t.Fatalf("down 0012: %v", err)
	}
	if !schemaExists(t) {
		t.Fatal("schema bn absent after rolling back only 0012")
	}
	if err := pg.Down(ctx, pgURL); err != nil {
		t.Fatalf("down 0011: %v", err)
	}
	if !schemaExists(t) {
		t.Fatal("schema bn absent after rolling back only 0011")
	}
	if err := pg.Down(ctx, pgURL); err != nil {
		t.Fatalf("down 0010: %v", err)
	}
	if !schemaExists(t) {
		t.Fatal("schema bn absent after rolling back only 0010")
	}
	if err := pg.Down(ctx, pgURL); err != nil {
		t.Fatalf("down 0009: %v", err)
	}
	if !schemaExists(t) {
		t.Fatal("schema bn absent after rolling back only 0009")
	}
	if err := pg.Down(ctx, pgURL); err != nil {
		t.Fatalf("down 0008: %v", err)
	}
	if !schemaExists(t) {
		t.Fatal("schema bn absent after rolling back only 0008")
	}
	if err := pg.Down(ctx, pgURL); err != nil {
		t.Fatalf("down 0007: %v", err)
	}
	if !schemaExists(t) {
		t.Fatal("schema bn absent after rolling back only 0007")
	}
	if err := pg.Down(ctx, pgURL); err != nil {
		t.Fatalf("down 0006: %v", err)
	}
	if !schemaExists(t) {
		t.Fatal("schema bn absent after rolling back only 0006")
	}
	if err := pg.Down(ctx, pgURL); err != nil {
		t.Fatalf("down 0005: %v", err)
	}
	if !schemaExists(t) {
		t.Fatal("schema bn absent after rolling back only 0005")
	}
	if err := pg.Down(ctx, pgURL); err != nil {
		t.Fatalf("down 0004: %v", err)
	}
	if !schemaExists(t) {
		t.Fatal("schema bn absent after rolling back only 0004")
	}
	if err := pg.Down(ctx, pgURL); err != nil {
		t.Fatalf("down 0003: %v", err)
	}
	if !schemaExists(t) {
		t.Fatal("schema bn absent after rolling back only 0003")
	}
	if err := pg.Down(ctx, pgURL); err != nil {
		t.Fatalf("down 0002: %v", err)
	}
	if !schemaExists(t) {
		t.Fatal("schema bn absent after rolling back only 0002")
	}
	if err := pg.Down(ctx, pgURL); err != nil {
		t.Fatalf("down 0001: %v", err)
	}
	if schemaExists(t) {
		t.Fatal("schema bn present after full rollback")
	}
	if err := pg.Up(ctx, pgURL); err != nil {
		t.Fatalf("re-up: %v", err)
	}
	if !schemaExists(t) {
		t.Fatal("schema bn absent after re-up")
	}
}

func TestMigrate0038BackfillsKeyBreakClass(t *testing.T) {
	ctx := context.Background()
	if err := pg.Up(ctx, pgURL); err != nil {
		t.Fatalf("up: %v", err)
	}
	if err := pg.Down(ctx, pgURL); err != nil {
		t.Fatalf("down 0054: %v", err)
	}
	if err := pg.Down(ctx, pgURL); err != nil {
		t.Fatalf("down 0053: %v", err)
	}
	if err := pg.Down(ctx, pgURL); err != nil {
		t.Fatalf("down 0052: %v", err)
	}
	if err := pg.Down(ctx, pgURL); err != nil {
		t.Fatalf("down 0051: %v", err)
	}
	if err := pg.Down(ctx, pgURL); err != nil {
		t.Fatalf("down 0050: %v", err)
	}
	if err := pg.Down(ctx, pgURL); err != nil {
		t.Fatalf("down 0049: %v", err)
	}
	if err := pg.Down(ctx, pgURL); err != nil {
		t.Fatalf("down 0048: %v", err)
	}
	if err := pg.Down(ctx, pgURL); err != nil {
		t.Fatalf("down 0047: %v", err)
	}
	if err := pg.Down(ctx, pgURL); err != nil {
		t.Fatalf("down 0046: %v", err)
	}
	if err := pg.Down(ctx, pgURL); err != nil {
		t.Fatalf("down 0045: %v", err)
	}
	if err := pg.Down(ctx, pgURL); err != nil {
		t.Fatalf("down 0044: %v", err)
	}
	if err := pg.Down(ctx, pgURL); err != nil {
		t.Fatalf("down 0043: %v", err)
	}
	if err := pg.Down(ctx, pgURL); err != nil {
		t.Fatalf("down 0042: %v", err)
	}
	if err := pg.Down(ctx, pgURL); err != nil {
		t.Fatalf("down 0041: %v", err)
	}
	if err := pg.Down(ctx, pgURL); err != nil {
		t.Fatalf("down 0040: %v", err)
	}
	if !relExists(t, "bn.recoveries") {
		t.Fatal("bn.recoveries absent after rolling back 0040; cannot stage the pre-0038 recoveries rows this test inserts")
	}
	if err := pg.Down(ctx, pgURL); err != nil {
		t.Fatalf("down 0039: %v", err)
	}
	if err := pg.Down(ctx, pgURL); err != nil {
		t.Fatalf("down 0038: %v", err)
	}
	if relExists(t, "bn.key_break_class") {
		t.Fatal("bn.key_break_class still present after rolling back 0038; cannot stage a pre-0038 state")
	}

	pubkey := make([]byte, 33)
	if _, err := rand.Read(pubkey); err != nil {
		t.Fatalf("rand: %v", err)
	}
	if _, err := pool.Exec(ctx,
		`INSERT INTO bn.keys (pubkey, source, curve, algo) VALUES ($1, 'test', 1, 1)`,
		pubkey); err != nil {
		t.Fatalf("insert keys row: %v", err)
	}
	rec := func(cause, r, h byte) error {
		_, err := pool.Exec(ctx,
			`INSERT INTO bn.recoveries (pubkey, source, r, msg_hash, recovery_cause)
			 VALUES ($1, 'test', $2, $3, $4)`,
			pubkey, []byte{r}, []byte{h}, cause)
		return err
	}
	for _, a := range []struct{ cause, r, h byte }{{1, 0x11, 0xaa}, {1, 0x22, 0xbb}, {5, 0x33, 0xcc}} {
		if err := rec(a.cause, a.r, a.h); err != nil {
			t.Fatalf("insert recovery (cause %d): %v", a.cause, err)
		}
	}
	if err := pg.Up(ctx, pgURL); err != nil {
		t.Fatalf("re-up 0038 (backfill failed): %v", err)
	}

	var classes []int
	rows, err := pool.Query(ctx,
		`SELECT class FROM bn.key_break_class WHERE pubkey=$1 AND source='test' ORDER BY class`, pubkey)
	if err != nil {
		t.Fatalf("read classes: %v", err)
	}
	for rows.Next() {
		var c int
		if err := rows.Scan(&c); err != nil {
			t.Fatalf("scan class: %v", err)
		}
		classes = append(classes, c)
	}
	rows.Close()
	if len(classes) != 2 || classes[0] != 1 || classes[1] != 5 {
		t.Fatalf("classes = %v, want [1 5]", classes)
	}

	var blob map[string]any
	if err := pool.QueryRow(ctx,
		`SELECT replay FROM bn.key_break_class WHERE pubkey=$1 AND source='test' AND class=1`,
		pubkey).Scan(&blob); err != nil {
		t.Fatalf("read class-1 blob: %v", err)
	}
	if blob["v"] != float64(1) || blob["class"] != float64(1) ||
		blob["curve"] != float64(1) || blob["algo"] != float64(1) {
		t.Errorf("class-1 blob header = %v, want v=1 class=1 curve=1 algo=1", blob)
	}
	sigs, ok := blob["signatures"].([]any)
	if !ok || len(sigs) != 2 {
		t.Fatalf("class-1 blob signatures = %v, want 2 entries", blob["signatures"])
	}
	first, _ := sigs[0].(map[string]any)
	if first["r"] != "11" || first["msg_hash"] != "aa" {
		t.Errorf("class-1 first sig = %v, want r=11 msg_hash=aa (hex)", first)
	}

	var blob5 map[string]any
	if err := pool.QueryRow(ctx,
		`SELECT replay FROM bn.key_break_class WHERE pubkey=$1 AND source='test' AND class=5`,
		pubkey).Scan(&blob5); err != nil {
		t.Fatalf("read class-5 blob: %v", err)
	}
	if sigs5, ok := blob5["signatures"].([]any); !ok || len(sigs5) != 1 {
		t.Errorf("class-5 blob signatures = %v, want 1 entry", blob5["signatures"])
	}

	for _, q := range []string{
		`DELETE FROM bn.key_break_class WHERE pubkey=$1`,
		`DELETE FROM bn.keys WHERE pubkey=$1`,
	} {
		if _, err := pool.Exec(ctx, q, pubkey); err != nil {
			t.Fatalf("cleanup %q: %v", q, err)
		}
	}
}

func TestRequireCurrentRejectsSchemaDrift(t *testing.T) {
	ctx := context.Background()
	if err := pg.Up(ctx, pgURL); err != nil {
		t.Fatalf("up: %v", err)
	}

	if err := pg.RequireCurrent(ctx, pgURL); err != nil {
		t.Fatalf("RequireCurrent on a current schema: %v", err)
	}

	if err := pg.Down(ctx, pgURL); err != nil {
		t.Fatalf("down: %v", err)
	}
	err := pg.RequireCurrent(ctx, pgURL)
	if err == nil {
		t.Fatal("RequireCurrent on a behind schema returned nil; want error")
	}
	if !strings.Contains(err.Error(), "behind") || !strings.Contains(err.Error(), "migrate up") {
		t.Errorf("behind error should say 'behind' and name `migrate up`; got %q", err)
	}
	if err := pg.Up(ctx, pgURL); err != nil {
		t.Fatalf("re-up: %v", err)
	}

	const future = 1 << 30
	if _, err := pool.Exec(ctx,
		"INSERT INTO goose_db_version (version_id, is_applied) VALUES ($1, true)", future); err != nil {
		t.Fatalf("inject future version: %v", err)
	}
	err = pg.RequireCurrent(ctx, pgURL)
	if _, derr := pool.Exec(ctx,
		"DELETE FROM goose_db_version WHERE version_id=$1", future); derr != nil {
		t.Fatalf("cleanup future version: %v", derr)
	}
	if err == nil {
		t.Fatal("RequireCurrent on an ahead schema returned nil; want error")
	}
	if !strings.Contains(err.Error(), "ahead") {
		t.Errorf("ahead error should say 'ahead'; got %q", err)
	}
}

func TestMigrateIdempotent(t *testing.T) {
	ctx := context.Background()
	if err := pg.Up(ctx, pgURL); err != nil {
		t.Fatalf("up: %v", err)
	}
	var first int64
	if err := pool.QueryRow(ctx,
		"SELECT max(version_id) FROM goose_db_version").Scan(&first); err != nil {
		t.Fatalf("read goose version: %v", err)
	}
	if first <= 0 {
		t.Fatalf("goose version = %d after up; want the latest migration applied (> 0)", first)
	}
	if err := pg.Up(ctx, pgURL); err != nil {
		t.Fatalf("second up: %v", err)
	}
	var second int64
	if err := pool.QueryRow(ctx,
		"SELECT max(version_id) FROM goose_db_version").Scan(&second); err != nil {
		t.Fatalf("read goose version: %v", err)
	}
	if second != first {
		t.Fatalf("goose version changed on a second up: %d -> %d (up is not idempotent)", first, second)
	}
}

func reuseMembersPubkeyIndexDef(t *testing.T) string {
	t.Helper()
	var indexdef string
	if err := pool.QueryRow(context.Background(), `
		SELECT indexdef FROM pg_indexes
		WHERE schemaname='bn' AND tablename='nonce_reuse_members'
		  AND indexname='idx_nonce_reuse_members_pubkey'`).
		Scan(&indexdef); err != nil {
		t.Fatalf("query idx_nonce_reuse_members_pubkey: %v", err)
	}
	return indexdef
}

func TestReuseMembersPubkeyIndex(t *testing.T) {
	ctx := context.Background()
	if err := pg.Up(ctx, pgURL); err != nil {
		t.Fatalf("up: %v", err)
	}
	if def := reuseMembersPubkeyIndexDef(t); !strings.Contains(def, "(pubkey, curve, r)") {
		t.Errorf("idx_nonce_reuse_members_pubkey is not the covering (pubkey, curve, r); got %q", def)
	}
}

func TestCrossKeyMemberPrimaryKey(t *testing.T) {
	ctx := context.Background()
	if err := pg.Up(ctx, pgURL); err != nil {
		t.Fatalf("up: %v", err)
	}
	var pkdef string
	if err := pool.QueryRow(ctx, `
		SELECT pg_get_indexdef(i.indexrelid)
		FROM pg_index i
		JOIN pg_class c ON c.oid = i.indrelid
		JOIN pg_namespace n ON n.oid = c.relnamespace
		WHERE n.nspname='bn' AND c.relname='cross_key_member' AND i.indisprimary`).
		Scan(&pkdef); err != nil {
		t.Fatalf("query cross_key_member primary key: %v", err)
	}
	if !strings.Contains(pkdef, "(pubkey, curve, r)") {
		t.Errorf("cross_key_member PK is not (pubkey, curve, r); got %q", pkdef)
	}
}

func TestMigrate0047BootstrapsHistoricalCrossKeyMembers(t *testing.T) {
	ctx := context.Background()
	if err := pg.Up(ctx, pgURL); err != nil {
		t.Fatalf("up: %v", err)
	}
	if err := pg.Down(ctx, pgURL); err != nil {
		t.Fatalf("down 0054: %v", err)
	}
	if err := pg.Down(ctx, pgURL); err != nil {
		t.Fatalf("down 0053: %v", err)
	}
	if err := pg.Down(ctx, pgURL); err != nil {
		t.Fatalf("down 0052: %v", err)
	}
	if err := pg.Down(ctx, pgURL); err != nil {
		t.Fatalf("down 0051: %v", err)
	}
	if err := pg.Down(ctx, pgURL); err != nil {
		t.Fatalf("down 0050: %v", err)
	}
	if err := pg.Down(ctx, pgURL); err != nil {
		t.Fatalf("down 0049: %v", err)
	}
	if err := pg.Down(ctx, pgURL); err != nil {
		t.Fatalf("down 0048: %v", err)
	}
	if err := pg.Down(ctx, pgURL); err != nil {
		t.Fatalf("down 0047: %v", err)
	}
	if relExists(t, "bn.cross_key_member") {
		t.Fatal("cross_key_member still present after rolling back 0047")
	}

	p1, p2 := []byte{0x11}, []byte{0x22}
	rX, rI := []byte{0xAA}, []byte{0xBB}
	seed := func(r, pk []byte, mh byte) {
		if _, err := pool.Exec(ctx,
			`INSERT INTO bn.nonce_reuse_members (curve,r,pubkey,source,msg_hash,recovered)
			 VALUES (1,$1,$2,'test',$3,false)`, r, pk, []byte{mh}); err != nil {
			t.Fatalf("seed nonce_reuse_members: %v", err)
		}
	}
	seed(rX, p1, 0x01)
	seed(rX, p2, 0x02)
	seed(rI, p1, 0x03)
	seed(rI, p1, 0x04)

	if err := pg.Up(ctx, pgURL); err != nil {
		t.Fatalf("re-up 0047 (bootstrap): %v", err)
	}

	got := map[string]bool{}
	rows, err := pool.Query(ctx, `SELECT pubkey, r FROM bn.cross_key_member`)
	if err != nil {
		t.Fatalf("read cross_key_member: %v", err)
	}
	for rows.Next() {
		var pk, r []byte
		if err := rows.Scan(&pk, &r); err != nil {
			rows.Close()
			t.Fatalf("scan: %v", err)
		}
		got[fmt.Sprintf("%x/%x", pk, r)] = true
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		t.Fatalf("iterate: %v", err)
	}
	want := map[string]bool{"11/aa": true, "22/aa": true}
	if len(got) != len(want) {
		t.Fatalf("cross_key_member bootstrap = %v, want exactly %v (no intra-key rI member)", got, want)
	}
	for k := range want {
		if !got[k] {
			t.Fatalf("cross_key_member bootstrap missing %s; got %v", k, got)
		}
	}
	if got["11/bb"] {
		t.Fatal("cross_key_member bootstrap indexed the intra-key point rI (P1,rI) — the HAVING count(DISTINCT pubkey)>=2 gate failed")
	}

	if _, err := pool.Exec(ctx, `DELETE FROM bn.nonce_reuse_members WHERE r IN ($1,$2)`, rX, rI); err != nil {
		t.Fatalf("cleanup nonce_reuse_members: %v", err)
	}
	if _, err := pool.Exec(ctx, `DELETE FROM bn.cross_key_member WHERE r IN ($1,$2)`, rX, rI); err != nil {
		t.Fatalf("cleanup cross_key_member: %v", err)
	}
}

func TestSignaturesKeySourceSeqIndex(t *testing.T) {
	ctx := context.Background()
	if err := pg.Up(ctx, pgURL); err != nil {
		t.Fatalf("up: %v", err)
	}
	var indexdef string
	if err := pool.QueryRow(ctx, `
		SELECT indexdef FROM pg_indexes
		WHERE schemaname='bn' AND tablename='signatures'
		  AND indexname='idx_signatures_key_source_seq'`).
		Scan(&indexdef); err != nil {
		t.Fatalf("query idx_signatures_key_source_seq: %v", err)
	}
	if !strings.Contains(indexdef, "(key_id, source, ingest_seq)") {
		t.Errorf("idx_signatures_key_source_seq does not index (key_id, source, ingest_seq); got %q", indexdef)
	}
}

func pendingScheduleShardIndexDef(t *testing.T) string {
	t.Helper()
	ctx := context.Background()
	if err := pg.Up(ctx, pgURL); err != nil {
		t.Fatalf("up: %v", err)
	}
	var indexdef string
	if err := pool.QueryRow(ctx, `
		SELECT indexdef FROM pg_indexes
		WHERE schemaname='bn' AND tablename='pending_schedule'
		  AND indexname='idx_pending_schedule_shard'`).
		Scan(&indexdef); err != nil {
		t.Fatalf("query idx_pending_schedule_shard: %v", err)
	}
	return indexdef
}

func TestPendingScheduleShardIndex(t *testing.T) {
	indexdef := pendingScheduleShardIndexDef(t)
	if !regexp.MustCompile(`key_id % \(?\s*64`).MatchString(indexdef) {
		t.Errorf("idx_pending_schedule_shard does not use the (key_id %% 64) shard expression; got %q", indexdef)
	}
	if !strings.Contains(indexdef, ", key_id, source)") {
		t.Errorf("idx_pending_schedule_shard does not index the trailing (key_id, source) columns; got %q", indexdef)
	}
}

func TestPendingScheduleShardIndexModulusMatchesConst(t *testing.T) {
	indexdef := pendingScheduleShardIndexDef(t)
	m := regexp.MustCompile(`%\s*\(?\s*(\d+)`).FindStringSubmatch(indexdef)
	if m == nil {
		t.Fatalf("no modulus literal in shard index def %q", indexdef)
	}
	mod, err := strconv.Atoi(m[1])
	if err != nil {
		t.Fatalf("parse modulus %q: %v", m[1], err)
	}
	if mod != pgstore.PendingScheduleShardModulus {
		t.Fatalf("shard index modulus %d != pgstore.PendingScheduleShardModulus %d — the dispatcher would sweep shards the claim cannot reach or the index would not match the query (slow)",
			mod, pgstore.PendingScheduleShardModulus)
	}
}

func TestHashPartitionDistribution(t *testing.T) {
	ctx := context.Background()
	if err := pg.Up(ctx, pgURL); err != nil {
		t.Fatalf("up: %v", err)
	}
	if _, err := pool.Exec(ctx, "TRUNCATE bn.keys"); err != nil {
		t.Fatalf("truncate: %v", err)
	}
	for i := 0; i < 1000; i++ {
		pubkey := make([]byte, 33)
		if _, err := rand.Read(pubkey); err != nil {
			t.Fatalf("rand: %v", err)
		}
		if _, err := pool.Exec(ctx,
			"INSERT INTO bn.keys (pubkey, source, curve, algo) VALUES ($1, 'test', 1, 1)", pubkey); err != nil {
			t.Fatalf("insert key %d: %v", i, err)
		}
	}
	var partitionsHit int
	if err := pool.QueryRow(ctx,
		"SELECT count(DISTINCT tableoid) FROM bn.keys").Scan(&partitionsHit); err != nil {
		t.Fatalf("count partitions: %v", err)
	}
	if partitionsHit != 64 {
		t.Fatalf("rows landed in %d partitions, want all 64", partitionsHit)
	}
}

func TestKeysCompositePKAllowsMultipleSourcesPerPubkey(t *testing.T) {
	ctx := context.Background()
	if err := pg.Up(ctx, pgURL); err != nil {
		t.Fatalf("up: %v", err)
	}
	if _, err := pool.Exec(ctx, "TRUNCATE bn.keys"); err != nil {
		t.Fatalf("truncate: %v", err)
	}
	pubkey := make([]byte, 33)
	if _, err := rand.Read(pubkey); err != nil {
		t.Fatalf("rand: %v", err)
	}
	if _, err := pool.Exec(ctx,
		"INSERT INTO bn.keys (pubkey, source, curve, algo) VALUES ($1, 'ethereum', 1, 1)", pubkey); err != nil {
		t.Fatalf("insert ethereum row: %v", err)
	}
	if _, err := pool.Exec(ctx,
		"INSERT INTO bn.keys (pubkey, source, curve, algo) VALUES ($1, 'gnosis', 1, 1)", pubkey); err != nil {
		t.Fatalf("insert gnosis row: %v", err)
	}
	var n int
	if err := pool.QueryRow(ctx,
		"SELECT count(*) FROM bn.keys WHERE pubkey=$1", pubkey).Scan(&n); err != nil {
		t.Fatalf("count: %v", err)
	}
	if n != 2 {
		t.Fatalf("rows for pubkey = %d, want 2", n)
	}
}

func TestKeysCompositePKRejectsDuplicate(t *testing.T) {
	ctx := context.Background()
	if err := pg.Up(ctx, pgURL); err != nil {
		t.Fatalf("up: %v", err)
	}
	if _, err := pool.Exec(ctx, "TRUNCATE bn.keys"); err != nil {
		t.Fatalf("truncate: %v", err)
	}
	pubkey := make([]byte, 33)
	if _, err := rand.Read(pubkey); err != nil {
		t.Fatalf("rand: %v", err)
	}
	if _, err := pool.Exec(ctx,
		"INSERT INTO bn.keys (pubkey, source, curve, algo) VALUES ($1, 'ethereum', 1, 1)", pubkey); err != nil {
		t.Fatalf("insert first: %v", err)
	}
	if _, err := pool.Exec(ctx,
		"INSERT INTO bn.keys (pubkey, source, curve, algo) VALUES ($1, 'ethereum', 1, 1)", pubkey); err == nil {
		t.Fatal("duplicate (pubkey, ethereum) insert succeeded; want PK violation")
	}
}

func TestPooledSentinelRegisteredByMigration(t *testing.T) {
	ctx := context.Background()
	if err := pg.Up(ctx, pgURL); err != nil {
		t.Fatalf("up: %v", err)
	}
	var s string
	var normalized bool
	if err := pool.QueryRow(ctx,
		"SELECT source, normalized FROM bn.sources WHERE source='@pooled'").
		Scan(&s, &normalized); err != nil {
		t.Fatalf("query @pooled: %v", err)
	}
	if s != "@pooled" {
		t.Fatalf("got source=%q, want @pooled", s)
	}
}

func TestSourcesCheckRejectsUndocumentedAtPrefix(t *testing.T) {
	ctx := context.Background()
	if err := pg.Up(ctx, pgURL); err != nil {
		t.Fatalf("up: %v", err)
	}
	if _, err := pool.Exec(ctx,
		"INSERT INTO bn.sources (source, normalized) VALUES ('@evm-replayable', true)"); err == nil {
		t.Fatal("@evm-replayable insert succeeded; want CHECK violation")
	}
	if _, err := pool.Exec(ctx,
		"INSERT INTO bn.sources (source, normalized) VALUES ('@anything', false)"); err == nil {
		t.Fatal("@anything insert succeeded; want CHECK violation")
	}
}

func TestSourcesCheckAcceptsRegisteredNames(t *testing.T) {
	ctx := context.Background()
	if err := pg.Up(ctx, pgURL); err != nil {
		t.Fatalf("up: %v", err)
	}
	for _, name := range []string{"ethereum", "gnosis", "polygon", "bsc", "bitcoin", "dnssec"} {
		if _, err := pool.Exec(ctx,
			"INSERT INTO bn.sources (source, normalized) VALUES ($1, true) ON CONFLICT DO NOTHING", name); err != nil {
			t.Fatalf("insert %s: %v", name, err)
		}
	}
}

func TestTransactionAtomicity(t *testing.T) {
	ctx := context.Background()
	if err := pg.Up(ctx, pgURL); err != nil {
		t.Fatalf("up: %v", err)
	}
	if _, err := pool.Exec(ctx, "TRUNCATE bn.keys, bn.pending_schedule"); err != nil {
		t.Fatalf("truncate: %v", err)
	}
	pubkey := make([]byte, 33)
	if _, err := rand.Read(pubkey); err != nil {
		t.Fatalf("rand: %v", err)
	}

	tx, err := pool.Begin(ctx)
	if err != nil {
		t.Fatalf("begin: %v", err)
	}
	if _, err := tx.Exec(ctx,
		"INSERT INTO bn.keys (pubkey, source, curve, algo) VALUES ($1, 'test', 1, 1)", pubkey); err != nil {
		t.Fatalf("tx insert key: %v", err)
	}
	if _, err := tx.Exec(ctx,
		"INSERT INTO bn.pending_schedule (key_id, source) VALUES (1, 'test')"); err != nil {
		t.Fatalf("tx insert pending_schedule: %v", err)
	}
	if err := tx.Rollback(ctx); err != nil {
		t.Fatalf("rollback: %v", err)
	}
	if k, p := counts(t); k != 0 || p != 0 {
		t.Fatalf("after rollback keys=%d pending_schedule=%d, want 0/0", k, p)
	}

	tx, err = pool.Begin(ctx)
	if err != nil {
		t.Fatalf("begin: %v", err)
	}
	if _, err := tx.Exec(ctx,
		"INSERT INTO bn.keys (pubkey, source, curve, algo) VALUES ($1, 'test', 1, 1)", pubkey); err != nil {
		t.Fatalf("tx insert key: %v", err)
	}
	if _, err := tx.Exec(ctx,
		"INSERT INTO bn.pending_schedule (key_id, source) VALUES (1, 'test')"); err != nil {
		t.Fatalf("tx insert pending_schedule: %v", err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatalf("commit: %v", err)
	}
	if k, p := counts(t); k != 1 || p != 1 {
		t.Fatalf("after commit keys=%d pending_schedule=%d, want 1/1", k, p)
	}
}

func TestPubkeysGetOrCreateIsStable(t *testing.T) {
	ctx := context.Background()
	if err := pg.Up(ctx, pgURL); err != nil {
		t.Fatalf("up: %v", err)
	}
	if _, err := pool.Exec(ctx, "TRUNCATE bn.pubkeys CASCADE"); err != nil {
		t.Fatalf("truncate: %v", err)
	}
	pubkey := make([]byte, 33)
	if _, err := rand.Read(pubkey); err != nil {
		t.Fatalf("rand: %v", err)
	}
	const getOrCreate = `INSERT INTO bn.pubkeys (pubkey, curve, algo) VALUES ($1, 1, 1)
		ON CONFLICT (pubkey) DO UPDATE SET pubkey = excluded.pubkey RETURNING key_id`
	var first, second int64
	if err := pool.QueryRow(ctx, getOrCreate, pubkey).Scan(&first); err != nil {
		t.Fatalf("first get-or-create: %v", err)
	}
	if err := pool.QueryRow(ctx, getOrCreate, pubkey).Scan(&second); err != nil {
		t.Fatalf("second get-or-create: %v", err)
	}
	if first != second {
		t.Fatalf("get-or-create returned key_id %d then %d; want stable", first, second)
	}
	var rows int
	if err := pool.QueryRow(ctx, "SELECT count(*) FROM bn.pubkeys WHERE pubkey=$1", pubkey).Scan(&rows); err != nil {
		t.Fatalf("count: %v", err)
	}
	if rows != 1 {
		t.Fatalf("pubkeys rows for one pubkey = %d, want 1", rows)
	}
}

func TestPubkeysRejectsBadEnumCodes(t *testing.T) {
	ctx := context.Background()
	if err := pg.Up(ctx, pgURL); err != nil {
		t.Fatalf("up: %v", err)
	}
	pubkey := make([]byte, 33)
	if _, err := rand.Read(pubkey); err != nil {
		t.Fatalf("rand: %v", err)
	}
	if _, err := pool.Exec(ctx,
		"INSERT INTO bn.pubkeys (pubkey, curve, algo) VALUES ($1, 10, 1)", pubkey); err == nil {
		t.Fatal("curve=10 insert succeeded; want CHECK violation")
	}
	if _, err := pool.Exec(ctx,
		"INSERT INTO bn.pubkeys (pubkey, curve, algo) VALUES ($1, 1, 4)", pubkey); err == nil {
		t.Fatal("algo=4 insert succeeded; want CHECK violation")
	}
	eddsaKey := make([]byte, 32)
	if _, err := rand.Read(eddsaKey); err != nil {
		t.Fatalf("rand: %v", err)
	}
	if _, err := pool.Exec(ctx,
		"INSERT INTO bn.pubkeys (pubkey, curve, algo) VALUES ($1, 8, 3)", eddsaKey); err != nil {
		t.Fatalf("EdDSA (curve=8, algo=3) insert rejected; want accepted: %v", err)
	}
}

func TestSignaturesPKRejectsDuplicate(t *testing.T) {
	ctx := context.Background()
	if err := pg.Up(ctx, pgURL); err != nil {
		t.Fatalf("up: %v", err)
	}
	if _, err := pool.Exec(ctx, "TRUNCATE bn.signatures CASCADE"); err != nil {
		t.Fatalf("truncate: %v", err)
	}
	r := []byte("r-value")
	mh := []byte("msg-hash")
	const ins = `INSERT INTO bn.signatures (key_id, r, s, msg_hash, source, ingest_seq)
		VALUES (1, $1, $2, $3, 'test', $4)`
	if _, err := pool.Exec(ctx, ins, r, []byte("s1"), mh, 1); err != nil {
		t.Fatalf("first insert: %v", err)
	}
	if _, err := pool.Exec(ctx, ins, r, []byte("s2"), mh, 2); err == nil {
		t.Fatal("duplicate (key_id, r, msg_hash) insert succeeded; want PK violation")
	}
}

func TestSignaturesHashPartitionDistribution(t *testing.T) {
	ctx := context.Background()
	if err := pg.Up(ctx, pgURL); err != nil {
		t.Fatalf("up: %v", err)
	}
	if _, err := pool.Exec(ctx, "TRUNCATE bn.signatures CASCADE"); err != nil {
		t.Fatalf("truncate: %v", err)
	}
	for i := 0; i < 1000; i++ {
		r := make([]byte, 32)
		if _, err := rand.Read(r); err != nil {
			t.Fatalf("rand: %v", err)
		}
		if _, err := pool.Exec(ctx,
			`INSERT INTO bn.signatures (key_id, r, s, msg_hash, source, ingest_seq)
				VALUES ($1, $2, $3, $4, 'test', $5)`,
			int64(i), r, []byte("s"), []byte("mh"), int64(i)); err != nil {
			t.Fatalf("insert sig %d: %v", i, err)
		}
	}
	var partitionsHit int
	if err := pool.QueryRow(ctx,
		"SELECT count(DISTINCT tableoid) FROM bn.signatures").Scan(&partitionsHit); err != nil {
		t.Fatalf("count partitions: %v", err)
	}
	if partitionsHit != 64 {
		t.Fatalf("signatures landed in %d partitions, want all 64", partitionsHit)
	}
}

func TestSignaturesOldestFirstByIngestSeq(t *testing.T) {
	ctx := context.Background()
	if err := pg.Up(ctx, pgURL); err != nil {
		t.Fatalf("up: %v", err)
	}
	if _, err := pool.Exec(ctx, "TRUNCATE bn.signatures CASCADE"); err != nil {
		t.Fatalf("truncate: %v", err)
	}
	const keyID = int64(42)
	for _, seq := range []int64{30, 10, 20} {
		if _, err := pool.Exec(ctx,
			`INSERT INTO bn.signatures (key_id, r, s, msg_hash, source, ingest_seq)
				VALUES ($1, $2, 's', $3, 'test', $4)`,
			keyID, []byte(fmt.Sprintf("r-%d", seq)), []byte(fmt.Sprintf("mh-%d", seq)), seq); err != nil {
			t.Fatalf("insert seq %d: %v", seq, err)
		}
	}
	rows, err := pool.Query(ctx,
		"SELECT ingest_seq FROM bn.signatures WHERE key_id=$1 ORDER BY ingest_seq ASC LIMIT 2", keyID)
	if err != nil {
		t.Fatalf("query oldest: %v", err)
	}
	defer rows.Close()
	var got []int64
	for rows.Next() {
		var seq int64
		if err := rows.Scan(&seq); err != nil {
			t.Fatalf("scan: %v", err)
		}
		got = append(got, seq)
	}
	if err := rows.Err(); err != nil {
		t.Fatalf("rows err: %v", err)
	}
	if len(got) != 2 || got[0] != 10 || got[1] != 20 {
		t.Fatalf("2-oldest by ingest_seq = %v, want [10 20]", got)
	}
}

func TestKeysRecoveredPartialIndex(t *testing.T) {
	ctx := context.Background()
	if err := pg.Up(ctx, pgURL); err != nil {
		t.Fatalf("up: %v", err)
	}
	var indexdef string
	if err := pool.QueryRow(ctx, `
		SELECT indexdef FROM pg_indexes
		WHERE schemaname='bn' AND tablename='keys' AND indexname='idx_keys_recovered'`).
		Scan(&indexdef); err != nil {
		t.Fatalf("query idx_keys_recovered: %v", err)
	}
	if !strings.Contains(indexdef, "WHERE (status > 1)") {
		t.Errorf("idx_keys_recovered is not partial on status>1; got %q", indexdef)
	}
	if !strings.Contains(indexdef, "(status, pubkey)") {
		t.Errorf("idx_keys_recovered columns/order wrong; got %q", indexdef)
	}
}

func TestPendingReuseDedup(t *testing.T) {
	ctx := context.Background()
	if err := pg.Up(ctx, pgURL); err != nil {
		t.Fatalf("up: %v", err)
	}
	if _, err := pool.Exec(ctx, "TRUNCATE bn.pending_reuse"); err != nil {
		t.Fatalf("truncate: %v", err)
	}
	r := make([]byte, 32)
	if _, err := rand.Read(r); err != nil {
		t.Fatalf("rand: %v", err)
	}
	const enq = "INSERT INTO bn.pending_reuse (curve, r) VALUES (1, $1) ON CONFLICT DO NOTHING"
	for i := 0; i < 5; i++ {
		if _, err := pool.Exec(ctx, enq, r); err != nil {
			t.Fatalf("enqueue %d: %v", i, err)
		}
	}
	var n int
	if err := pool.QueryRow(ctx, "SELECT count(*) FROM bn.pending_reuse").Scan(&n); err != nil {
		t.Fatalf("count: %v", err)
	}
	if n != 1 {
		t.Fatalf("pending_reuse rows after 5 enqueues of one (curve, r) = %d, want 1", n)
	}
}

func counts(t *testing.T) (keys, pendingSchedule int) {
	t.Helper()
	ctx := context.Background()
	if err := pool.QueryRow(ctx, "SELECT count(*) FROM bn.keys").Scan(&keys); err != nil {
		t.Fatalf("count keys: %v", err)
	}
	if err := pool.QueryRow(ctx, "SELECT count(*) FROM bn.pending_schedule").Scan(&pendingSchedule); err != nil {
		t.Fatalf("count pending_schedule: %v", err)
	}
	return keys, pendingSchedule
}
