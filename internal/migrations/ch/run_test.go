package ch_test

import (
	"context"
	"database/sql"
	"fmt"
	"os"
	"testing"

	_ "github.com/ClickHouse/clickhouse-go/v2"
	"github.com/google/uuid"

	"bn/internal/dbtest"
	"bn/internal/migrations/ch"
)

var (
	chURL string
	db    *sql.DB
)

func TestMain(m *testing.M) {
	ctx := context.Background()
	url, terminate, err := dbtest.StartClickHouse(ctx)
	if err != nil {
		fmt.Fprintln(os.Stderr, "dbtest:", err)
		os.Exit(1)
	}
	code := run(url, m)
	if err := terminate(ctx); err != nil {
		fmt.Fprintln(os.Stderr, "terminate:", err)
	}
	os.Exit(code)
}

func run(url string, m *testing.M) int {
	chURL = url
	d, err := sql.Open("clickhouse", url)
	if err != nil {
		fmt.Fprintln(os.Stderr, "open db:", err)
		return 1
	}
	defer d.Close()
	db = d
	return m.Run()
}

func tableExists(t *testing.T, name string) bool {
	t.Helper()
	var n int
	if err := db.QueryRowContext(context.Background(),
		"SELECT count() FROM system.tables WHERE database='bn' AND name=?", name).
		Scan(&n); err != nil {
		t.Fatalf("check table %s: %v", name, err)
	}
	return n == 1
}

func TestMigrateApplyRollback(t *testing.T) {
	ctx := context.Background()
	if err := ch.Up(ctx, chURL); err != nil {
		t.Fatalf("up: %v", err)
	}
	if !tableExists(t, "attempts_ledger") {
		t.Fatal("bn.attempts_ledger absent after up")
	}
	if tableExists(t, "attempts_backfill_baseline") {
		t.Fatal("bn.attempts_backfill_baseline present after up; migration 0003 did not drop it")
	}

	if err := ch.Down(ctx, chURL); err != nil {
		t.Fatalf("down 0003: %v", err)
	}
	if !tableExists(t, "attempts_backfill_baseline") {
		t.Fatal("bn.attempts_backfill_baseline absent after rolling back 0003; its Down did not recreate it")
	}

	if err := ch.Down(ctx, chURL); err != nil {
		t.Fatalf("down 0002: %v", err)
	}
	if tableExists(t, "attempts_backfill_baseline") {
		t.Fatal("bn.attempts_backfill_baseline present after rolling back 0002")
	}
	if !tableExists(t, "attempts_ledger") {
		t.Fatal("bn.attempts_ledger should survive the 0002 rollback")
	}

	if err := ch.Down(ctx, chURL); err != nil {
		t.Fatalf("down 0001: %v", err)
	}
	if tableExists(t, "attempts_ledger") {
		t.Fatal("bn.attempts_ledger present after rolling back 0001")
	}

	if err := ch.Up(ctx, chURL); err != nil {
		t.Fatalf("re-up: %v", err)
	}
	if !tableExists(t, "attempts_ledger") {
		t.Fatal("bn.attempts_ledger absent after re-up")
	}
	if tableExists(t, "attempts_backfill_status") {
		t.Fatal("bn.attempts_backfill_status present after re-up; migration 0003 did not drop it")
	}
}

func TestMigrateIdempotent(t *testing.T) {
	ctx := context.Background()
	if err := ch.Up(ctx, chURL); err != nil {
		t.Fatalf("up: %v", err)
	}
	if err := ch.Up(ctx, chURL); err != nil {
		t.Fatalf("second up: %v", err)
	}
	var n int
	if err := db.QueryRowContext(ctx,
		"SELECT count() FROM default.schema_migrations WHERE version='0001'").Scan(&n); err != nil {
		t.Fatalf("count version: %v", err)
	}
	if n != 1 {
		t.Fatalf("version 0001 recorded %d times, want 1", n)
	}
}

func insertLedger(t *testing.T, r ledgerRow) {
	t.Helper()
	tx, err := db.Begin()
	if err != nil {
		t.Fatalf("begin: %v", err)
	}
	stmt, err := tx.Prepare(`INSERT INTO bn.attempts_ledger
		(pubkey, source, bias_type, bias_position, bias_size, signature_count, normalized,
		 wall_time_us, reductions, completed_at_ms, outcome, curve, algo, job_id, error_message)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`)
	if err != nil {
		t.Fatalf("prepare: %v", err)
	}
	if _, err := stmt.Exec(r.pubkey, r.source, r.biasType, r.biasPosition, r.biasSize,
		r.signatureCount, r.normalized, r.wallTimeUs, r.reductions, r.completedAtMs,
		r.outcome, r.curve, r.algo, r.jobID, r.errorMessage); err != nil {
		t.Fatalf("exec: %v", err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatalf("commit: %v", err)
	}
}

type ledgerRow struct {
	pubkey                 string
	source                 string
	biasType               int8
	biasPosition, biasSize int32
	signatureCount         int32
	normalized             bool
	wallTimeUs, reductions int64
	completedAtMs          int64
	outcome, curve, algo   int8
	jobID                  uuid.UUID
	errorMessage           *string
}

func TestLedgerAccumulatesCost(t *testing.T) {
	ctx := context.Background()
	if err := ch.Up(ctx, chURL); err != nil {
		t.Fatalf("up: %v", err)
	}
	if _, err := db.ExecContext(ctx, "TRUNCATE TABLE bn.attempts_ledger"); err != nil {
		t.Fatalf("truncate: %v", err)
	}
	base := ledgerRow{
		pubkey: "pk-cost", source: "bitcoin", biasType: 1, biasPosition: 1, biasSize: 8,
		signatureCount: 10, normalized: false, curve: 1, algo: 1, jobID: uuid.New(),
		outcome: 2,
	}
	r1 := base
	r1.wallTimeUs, r1.reductions, r1.completedAtMs = 100, 3, 1000
	insertLedger(t, r1)
	r2 := base
	r2.wallTimeUs, r2.reductions, r2.completedAtMs = 200, 5, 2000
	insertLedger(t, r2)

	var wall, red, completed int64
	if err := db.QueryRowContext(ctx, `
		SELECT sum(wall_time_us), sum(reductions), max(completed_at_ms)
		FROM bn.attempts_ledger
		WHERE pubkey='pk-cost'
		GROUP BY pubkey, source, bias_type, bias_position, bias_size, signature_count, normalized`,
	).Scan(&wall, &red, &completed); err != nil {
		t.Fatalf("group-by read: %v", err)
	}
	if wall != 300 || red != 8 || completed != 2000 {
		t.Fatalf("aggregates = (wall %d, red %d, completed %d), want (300, 8, 2000)", wall, red, completed)
	}
}

func TestLedgerOutcomeIsFailureSticky(t *testing.T) {
	ctx := context.Background()
	if err := ch.Up(ctx, chURL); err != nil {
		t.Fatalf("up: %v", err)
	}
	if _, err := db.ExecContext(ctx, "TRUNCATE TABLE bn.attempts_ledger"); err != nil {
		t.Fatalf("truncate: %v", err)
	}
	base := ledgerRow{
		pubkey: "pk-outcome", source: "bitcoin", biasType: 1, biasPosition: 1, biasSize: 8,
		signatureCount: 10, curve: 1, algo: 1, jobID: uuid.New(), completedAtMs: 1,
	}
	e := base
	e.outcome = 3
	e.completedAtMs = 2000
	insertLedger(t, e)
	f := base
	f.outcome = 2
	f.completedAtMs = 1000
	insertLedger(t, f)

	var outcome int8
	var distinctKeys int
	if err := db.QueryRowContext(ctx, `
		SELECT min(outcome), count(DISTINCT (pubkey, source, bias_type, bias_position, bias_size, signature_count, normalized))
		FROM bn.attempts_ledger
		WHERE pubkey='pk-outcome'`,
	).Scan(&outcome, &distinctKeys); err != nil {
		t.Fatalf("read: %v", err)
	}
	if outcome != 2 {
		t.Fatalf("min(outcome) = %d, want 2 (FAILURE-sticky over ERROR)", outcome)
	}
	if distinctKeys != 1 {
		t.Fatalf("count(DISTINCT key) = %d, want 1 (un-merged rows collapse)", distinctKeys)
	}
}
