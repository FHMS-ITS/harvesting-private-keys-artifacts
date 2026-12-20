package chstore_test

import (
	"context"
	"database/sql"
	"fmt"
	"os"
	"testing"

	_ "github.com/ClickHouse/clickhouse-go/v2"
	"github.com/google/uuid"

	"bn/internal/attemptrow"
	"bn/internal/chstore"
	"bn/internal/dbtest"
	chmig "bn/internal/migrations/ch"
)

var (
	store *chstore.Store
	rdb   *sql.DB
)

func TestMain(m *testing.M) {
	ctx := context.Background()
	url, terminate, err := dbtest.StartClickHouse(ctx)
	if err != nil {
		fmt.Fprintln(os.Stderr, "dbtest:", err)
		os.Exit(1)
	}
	if err := chmig.Up(ctx, url); err != nil {
		fmt.Fprintln(os.Stderr, "migrate-ch:", err)
		os.Exit(1)
	}
	s, err := chstore.Open(url)
	if err != nil {
		fmt.Fprintln(os.Stderr, "open chstore:", err)
		os.Exit(1)
	}
	rd, err := sql.Open("clickhouse", url)
	if err != nil {
		fmt.Fprintln(os.Stderr, "open sql:", err)
		os.Exit(1)
	}
	store, rdb = s, rd
	code := m.Run()
	_ = s.Close()
	_ = rd.Close()
	if err := terminate(ctx); err != nil {
		fmt.Fprintln(os.Stderr, "terminate:", err)
	}
	os.Exit(code)
}

func TestInsertAttemptsRoundTripAggregates(t *testing.T) {
	ctx := context.Background()
	if _, err := rdb.ExecContext(ctx, "TRUNCATE TABLE bn.attempts_ledger"); err != nil {
		t.Fatalf("truncate: %v", err)
	}
	pk := []byte("pk-ch-roundtrip")
	const offsetPosition = 1256
	base := attemptrow.Row{
		Pubkey: pk, Source: "bitcoin", BiasType: 1, BiasPosition: offsetPosition, BiasSize: 8,
		SignatureCount: 10, Curve: 1, Algo: 1, JobID: uuid.New(),
	}
	f1 := base
	f1.Outcome, f1.WallTimeUs, f1.Reductions, f1.CompletedAt = 2, 100, 3, 1000
	f2 := base
	f2.Outcome, f2.WallTimeUs, f2.Reductions, f2.CompletedAt = 2, 200, 5, 2000
	e1 := base
	msg := "boom"
	e1.Outcome, e1.WallTimeUs, e1.Reductions, e1.CompletedAt, e1.ErrMsg = 3, 50, 1, 3000, &msg

	if err := store.InsertAttempts(ctx, []attemptrow.Row{f1, f2, e1}); err != nil {
		t.Fatalf("InsertAttempts: %v", err)
	}

	var wall, red, completed int64
	var outcome int8
	var biasPosition int32
	var distinct uint64
	if err := rdb.QueryRowContext(ctx, `
		SELECT sum(wall_time_us), sum(reductions), max(completed_at_ms), min(outcome),
		       any(bias_position),
		       count(DISTINCT (pubkey, source, bias_type, bias_position, bias_size, signature_count, normalized))
		FROM bn.attempts_ledger WHERE pubkey = ?`, string(pk)).
		Scan(&wall, &red, &completed, &outcome, &biasPosition, &distinct); err != nil {
		t.Fatalf("group-by read: %v", err)
	}
	if biasPosition != offsetPosition {
		t.Errorf("bias_position = %d, want %d (offset position must round-trip through Int32)", biasPosition, offsetPosition)
	}
	if wall != 350 {
		t.Errorf("sum(wall_time_us) = %d, want 350 (100+200+50)", wall)
	}
	if red != 9 {
		t.Errorf("sum(reductions) = %d, want 9 (3+5+1)", red)
	}
	if completed != 3000 {
		t.Errorf("max(completed_at_ms) = %d, want 3000", completed)
	}
	if outcome != 2 {
		t.Errorf("min(outcome) = %d, want 2 (FAILURE-sticky over ERROR)", outcome)
	}
	if distinct != 1 {
		t.Errorf("count(DISTINCT key) = %d, want 1 (un-merged rows collapse)", distinct)
	}
}

func TestInsertAttemptsEmptyNoop(t *testing.T) {
	if err := store.InsertAttempts(context.Background(), nil); err != nil {
		t.Fatalf("empty InsertAttempts: %v", err)
	}
}

func TestInsertAttemptsStoredCombinatorsSurviveMerge(t *testing.T) {
	ctx := context.Background()
	if _, err := rdb.ExecContext(ctx, "TRUNCATE TABLE bn.attempts_ledger"); err != nil {
		t.Fatalf("truncate: %v", err)
	}
	pk := []byte("pk-ch-merge")
	base := attemptrow.Row{
		Pubkey: pk, Source: "bitcoin", BiasType: 1, BiasPosition: 1, BiasSize: 8,
		SignatureCount: 10, Curve: 1, Algo: 1, JobID: uuid.New(),
	}
	f1 := base
	f1.Outcome, f1.WallTimeUs, f1.Reductions, f1.CompletedAt = 2, 100, 3, 1000
	e1 := base
	msg := "boom"
	e1.Outcome, e1.WallTimeUs, e1.Reductions, e1.CompletedAt, e1.ErrMsg = 3, 200, 5, 2000, &msg
	if err := store.InsertAttempts(ctx, []attemptrow.Row{f1, e1}); err != nil {
		t.Fatalf("InsertAttempts: %v", err)
	}
	if _, err := rdb.ExecContext(ctx, "OPTIMIZE TABLE bn.attempts_ledger FINAL"); err != nil {
		t.Fatalf("optimize final: %v", err)
	}

	var rowCount uint64
	if err := rdb.QueryRowContext(ctx,
		"SELECT count() FROM bn.attempts_ledger WHERE pubkey = ?", string(pk)).Scan(&rowCount); err != nil {
		t.Fatalf("count after merge: %v", err)
	}
	if rowCount != 1 {
		t.Fatalf("merged row count = %d, want 1 (same-key rows collapse to one)", rowCount)
	}
	var outcome int8
	var wall, red, completed int64
	if err := rdb.QueryRowContext(ctx,
		"SELECT outcome, wall_time_us, reductions, completed_at_ms FROM bn.attempts_ledger WHERE pubkey = ?",
		string(pk)).Scan(&outcome, &wall, &red, &completed); err != nil {
		t.Fatalf("bare read of merged row: %v", err)
	}
	if outcome != 2 {
		t.Errorf("stored outcome = %d, want 2 (min combinator: FAILURE-sticky over ERROR)", outcome)
	}
	if wall != 300 {
		t.Errorf("stored wall_time_us = %d, want 300 (sum combinator)", wall)
	}
	if red != 8 {
		t.Errorf("stored reductions = %d, want 8 (sum combinator)", red)
	}
	if completed != 2000 {
		t.Errorf("stored completed_at_ms = %d, want 2000 (max combinator)", completed)
	}
}
