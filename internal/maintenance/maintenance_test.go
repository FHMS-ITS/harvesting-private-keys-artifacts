package maintenance

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"os"
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/testutil"

	"bn/internal/dbtest"
	pgmig "bn/internal/migrations/pg"
)

var pool *pgxpool.Pool

func TestMain(m *testing.M) {
	ctx := context.Background()
	pgu, pgTerm, err := dbtest.StartPostgres(ctx)
	if err != nil {
		fmt.Fprintln(os.Stderr, "postgres:", err)
		os.Exit(1)
	}
	defer pgTerm(ctx)
	if err := pgmig.Up(ctx, pgu); err != nil {
		fmt.Fprintln(os.Stderr, "migrate:", err)
		os.Exit(1)
	}
	p, err := pgxpool.New(ctx, pgu)
	if err != nil {
		fmt.Fprintln(os.Stderr, "pool:", err)
		os.Exit(1)
	}
	defer p.Close()
	pool = p
	os.Exit(m.Run())
}

func discardLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}

func TestValidateTables(t *testing.T) {
	if err := ValidateTables(context.Background(), pool); err != nil {
		t.Fatalf("ValidateTables on migrated schema: %v", err)
	}
}

func TestSweepOnMigratedSchema(t *testing.T) {
	ctx := context.Background()
	m := NewMetrics(prometheus.NewRegistry())
	Sweep(ctx, pool, VacuumThreshold, m, discardLogger())
	if _, err := deadTuples(ctx, pool, "bn.pending_schedule"); err != nil {
		t.Fatalf("deadTuples: %v", err)
	}
	if _, err := oldestXminAge(ctx, pool); err != nil {
		t.Fatalf("oldestXminAge: %v", err)
	}
}

func TestVacuumMechanismWorks(t *testing.T) {
	ctx := context.Background()
	const table = "bn.pending_schedule"

	conn, err := pool.Acquire(ctx)
	if err != nil {
		t.Fatalf("acquire: %v", err)
	}
	defer conn.Release()
	if _, err := conn.Exec(ctx, `
		INSERT INTO bn.pending_schedule (key_id, source)
		SELECT g, 'maint-test' FROM generate_series(1, 5000) g
		ON CONFLICT DO NOTHING`); err != nil {
		t.Fatalf("insert dead-tuple fixture: %v", err)
	}
	if _, err := conn.Exec(ctx, "DELETE FROM bn.pending_schedule WHERE source = 'maint-test'"); err != nil {
		t.Fatalf("delete fixture: %v", err)
	}
	if _, err := conn.Exec(ctx, "SELECT pg_stat_force_next_flush()"); err != nil {
		t.Fatalf("force stats flush: %v", err)
	}

	deadBefore, err := deadTuples(ctx, pool, table)
	if err != nil {
		t.Fatalf("deadTuples before: %v", err)
	}
	if deadBefore == 0 {
		t.Fatal("expected dead tuples from the DELETE fixture before vacuuming, got 0 (fixture or stats-flush broke)")
	}

	if _, err := pool.Exec(ctx, "VACUUM (ANALYZE, INDEX_CLEANUP ON) "+table, pgx.QueryExecModeSimpleProtocol); err != nil {
		t.Fatalf("VACUUM via the simple protocol (as Sweep runs it) must succeed: %v", err)
	}
	deadAfter, err := deadTuples(ctx, pool, table)
	if err != nil {
		t.Fatalf("deadTuples after: %v", err)
	}
	if deadAfter != 0 {
		t.Fatalf("pending_schedule has %d dead tuples after the sweep-style VACUUM (was %d before); VACUUM did not reclaim", deadAfter, deadBefore)
	}
}

func TestSweepClearsDeadLinePointers(t *testing.T) {
	ctx := context.Background()
	const table = "bn.pending_schedule"

	if _, err := pool.Exec(ctx, "CREATE EXTENSION IF NOT EXISTS pageinspect"); err != nil {
		t.Fatalf("pageinspect (needed to count dead line pointers) must be available: %v", err)
	}
	if _, err := pool.Exec(ctx, "ALTER TABLE "+table+" SET (autovacuum_enabled = off)"); err != nil {
		t.Fatalf("disable autovacuum on fixture: %v", err)
	}
	t.Cleanup(func() {
		_, _ = pool.Exec(ctx, "ALTER TABLE "+table+" RESET (autovacuum_enabled)")
		_, _ = pool.Exec(ctx, "TRUNCATE "+table)
	})

	buildBypassFixture := func(t *testing.T) int64 {
		t.Helper()
		conn, err := pool.Acquire(ctx)
		if err != nil {
			t.Fatalf("acquire: %v", err)
		}
		defer conn.Release()
		if _, err := conn.Exec(ctx, "TRUNCATE "+table); err != nil {
			t.Fatalf("truncate: %v", err)
		}
		if _, err := conn.Exec(ctx, `
			INSERT INTO bn.pending_schedule (key_id, source)
			SELECT g, 'bypass-test' FROM generate_series(1, 20000) g
			ON CONFLICT DO NOTHING`); err != nil {
			t.Fatalf("insert fixture: %v", err)
		}
		if _, err := conn.Exec(ctx,
			"DELETE FROM bn.pending_schedule WHERE source = 'bypass-test' AND key_id <= 30"); err != nil {
			t.Fatalf("delete fixture: %v", err)
		}
		if _, err := conn.Exec(ctx, "SELECT pg_stat_force_next_flush()"); err != nil {
			t.Fatalf("force stats flush: %v", err)
		}
		var relPages int64
		if err := conn.QueryRow(ctx,
			"SELECT pg_relation_size($1::regclass) / current_setting('block_size')::int", table).
			Scan(&relPages); err != nil {
			t.Fatalf("read rel_pages: %v", err)
		}
		return relPages
	}

	deadLinePointers := func(t *testing.T, relPages int64) int64 {
		t.Helper()
		var n int64
		if err := pool.QueryRow(ctx, `
			SELECT coalesce(sum(c), 0)
			FROM generate_series(0, $2 - 1) AS blk,
			     LATERAL (SELECT count(*) AS c
			              FROM heap_page_items(get_raw_page($1, blk::int))
			              WHERE lp_flags = 3) s`, table, relPages).Scan(&n); err != nil {
			t.Fatalf("count dead line pointers: %v", err)
		}
		return n
	}

	lpdeadPages := func(t *testing.T, relPages int64) int64 {
		t.Helper()
		var n int64
		if err := pool.QueryRow(ctx, `
			SELECT count(*)
			FROM generate_series(0, $2 - 1) AS blk
			WHERE EXISTS (SELECT 1 FROM heap_page_items(get_raw_page($1, blk::int)) WHERE lp_flags = 3)`,
			table, relPages).Scan(&n); err != nil {
			t.Fatalf("count lpdead pages: %v", err)
		}
		return n
	}

	t.Run("plain vacuum bypasses index cleanup and leaves dead line pointers", func(t *testing.T) {
		relPages := buildBypassFixture(t)
		if _, err := pool.Exec(ctx, "VACUUM (ANALYZE) "+table, pgx.QueryExecModeSimpleProtocol); err != nil {
			t.Fatalf("plain vacuum: %v", err)
		}
		pages := lpdeadPages(t, relPages)
		dlp := deadLinePointers(t, relPages)
		if pages == 0 || dlp == 0 {
			t.Fatalf("plain VACUUM left no dead line pointers (lpdead_pages=%d, dead_line_pointers=%d); "+
				"expected the index-scan bypass to leave them (fixture may be too small to bypass)", pages, dlp)
		}
		if bypassThreshold := relPages * 2 / 100; !(pages < bypassThreshold) {
			t.Fatalf("bypass precondition not met: lpdead_pages=%d not < floor(rel_pages*0.02)=%d "+
				"(rel_pages=%d) — the plain VACUUM would not bypass, so the control proves nothing; widen the fixture",
				pages, bypassThreshold, relPages)
		}
	})

	t.Run("Sweep forces index cleanup and clears dead line pointers", func(t *testing.T) {
		relPages := buildBypassFixture(t)
		m := NewMetrics(prometheus.NewRegistry())
		Sweep(ctx, pool, 10, m, discardLogger())
		if testutil.ToFloat64(m.LastVacuum.WithLabelValues(table)) == 0 {
			t.Fatalf("Sweep did not vacuum %s (dead-tuple gate skipped?) — cannot conclude cleanup", table)
		}
		if after := deadLinePointers(t, relPages); after != 0 {
			t.Fatalf("Sweep left %d dead line pointers; forced INDEX_CLEANUP ON did not clear them", after)
		}
	})
}
