package purge_test

import (
	"context"
	"fmt"
	"os"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	amqp "github.com/rabbitmq/amqp091-go"

	"bn/internal/dbtest"
	pgmig "bn/internal/migrations/pg"
	"bn/internal/purge"
	nonceregistry "bn/internal/registry"
)

var (
	pgPool   *pgxpool.Pool
	amqpCh   *amqp.Channel
	amqpConn *amqp.Connection
)

var testRegistry *nonceregistry.Registry

func TestMain(m *testing.M) {
	ctx := context.Background()

	pgURL, terminatePG, err := dbtest.StartPostgres(ctx)
	if err != nil {
		fmt.Fprintln(os.Stderr, "start pg:", err)
		os.Exit(1)
	}
	defer func() { _ = terminatePG(ctx) }()

	rmqURL, terminateRMQ, err := dbtest.StartRabbitMQ(ctx)
	if err != nil {
		fmt.Fprintln(os.Stderr, "start rmq:", err)
		os.Exit(1)
	}
	defer func() { _ = terminateRMQ(ctx) }()

	if err := pgmig.Up(ctx, pgURL); err != nil {
		fmt.Fprintln(os.Stderr, "pg migrate up:", err)
		os.Exit(1)
	}
	pool, err := pgxpool.New(ctx, pgURL)
	if err != nil {
		fmt.Fprintln(os.Stderr, "pg pool:", err)
		os.Exit(1)
	}
	defer pool.Close()
	pgPool = pool

	rmq, err := amqp.Dial(rmqURL)
	if err != nil {
		fmt.Fprintln(os.Stderr, "amqp dial:", err)
		os.Exit(1)
	}
	defer rmq.Close()
	amqpConn = rmq
	ch, err := rmq.Channel()
	if err != nil {
		fmt.Fprintln(os.Stderr, "amqp channel:", err)
		os.Exit(1)
	}
	defer ch.Close()
	amqpCh = ch

	for _, q := range []string{string(purge.SigIngest), string(purge.AttackScheduled), string(purge.AttackResult)} {
		if _, err := ch.QueueDeclare(q, true, false, false, false, nil); err != nil {
			fmt.Fprintln(os.Stderr, "declare queue:", err)
			os.Exit(1)
		}
	}

	regDir, err := os.MkdirTemp("", "bn-registry-purge-test")
	if err != nil {
		fmt.Fprintln(os.Stderr, "registry tempdir:", err)
		os.Exit(1)
	}
	reg, err := nonceregistry.Open(regDir)
	if err != nil {
		fmt.Fprintln(os.Stderr, "open test registry:", err)
		os.Exit(1)
	}
	testRegistry = reg

	os.Exit(m.Run())
}

type fakeCHLedger struct {
	rows      int64
	truncated int
}

func (f *fakeCHLedger) CountAttempts(context.Context) (int64, error) { return f.rows, nil }
func (f *fakeCHLedger) TruncateAttempts(context.Context) error {
	f.rows = 0
	f.truncated++
	return nil
}

var testBrokerQueues = []string{string(purge.SigIngest), string(purge.AttackScheduled), string(purge.AttackResult)}

func conns(t *testing.T) purge.Conns {
	t.Helper()
	return purge.Conns{PG: pgPool, AMQP: amqpCh, CH: &fakeCHLedger{}, BrokerQueues: testBrokerQueues, Registry: testRegistry}
}

func TestFullPurgeIncludesClickHouseLedger(t *testing.T) {
	ctx := context.Background()
	ch := &fakeCHLedger{rows: 42}
	c := purge.Conns{PG: pgPool, AMQP: amqpCh, CH: ch, BrokerQueues: testBrokerQueues, Registry: testRegistry}

	counts, err := purge.Count(ctx, c)
	if err != nil {
		t.Fatalf("Count: %v", err)
	}
	if counts.For(purge.AttemptsLedger) != 42 {
		t.Errorf("ledger count = %d, want 42", counts.For(purge.AttemptsLedger))
	}

	if err := purge.Apply(ctx, c, purge.All()); err != nil {
		t.Fatalf("Apply(All): %v", err)
	}
	if ch.truncated != 1 {
		t.Errorf("ledger truncated %d times, want 1", ch.truncated)
	}

	pgOnly, err := purge.ParseSelection([]string{"pg"}, nil)
	if err != nil {
		t.Fatalf("ParseSelection(pg): %v", err)
	}
	if pgOnly.Has(purge.AttemptsLedger) {
		t.Error("the 'pg' group must not include the ClickHouse ledger surface")
	}
	if !purge.All().Has(purge.AttemptsLedger) {
		t.Error("All() must include the ClickHouse ledger surface")
	}
}

func TestCountOnFreshSchemaReportsAllZero(t *testing.T) {
	counts, err := purge.Count(context.Background(), conns(t))
	if err != nil {
		t.Fatalf("Count: %v", err)
	}
	if counts.Total() != 0 {
		t.Fatalf("expected all-zero counts on fresh DB, got %+v", counts)
	}
}

func TestRegistryCoversEveryLiveTable(t *testing.T) {
	ctx := context.Background()
	rows, err := pgPool.Query(ctx, `
		SELECT n.nspname || '.' || c.relname
		  FROM pg_class c
		  JOIN pg_namespace n ON n.oid = c.relnamespace
		 WHERE n.nspname = 'bn'
		   AND c.relkind IN ('r', 'p')
		   AND NOT c.relispartition
		 ORDER BY 1`)
	if err != nil {
		t.Fatalf("query live bn.* tables: %v", err)
	}
	defer rows.Close()
	live := map[string]bool{}
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			t.Fatalf("scan table name: %v", err)
		}
		live[name] = true
	}
	if err := rows.Err(); err != nil {
		t.Fatalf("iterate live bn.* tables: %v", err)
	}
	if len(live) == 0 {
		t.Fatal("found no bn.* tables — migrations did not apply?")
	}

	registry := map[string]bool{}
	for _, name := range purge.PGTableNames() {
		registry[name] = true
	}

	for name := range live {
		if !registry[name] {
			t.Errorf("live table %s has no purge surface — add it to the registry", name)
		}
	}
	for name := range registry {
		if !live[name] {
			t.Errorf("purge surface %s names a table that does not exist — stale registry entry", name)
		}
	}
}

func TestApplyClearsSeededRowsAndQueues(t *testing.T) {
	ctx := context.Background()
	t.Cleanup(func() {
		if err := purge.Apply(ctx, conns(t), purge.All()); err != nil {
			t.Errorf("cleanup purge: %v", err)
		}
	})
	seedPGSources(t, ctx)
	seedPGSignature(t, ctx)
	seedQueue(t, purge.SigIngest)

	pre, err := purge.Count(ctx, conns(t))
	if err != nil {
		t.Fatalf("Count pre-apply: %v", err)
	}
	if pre.For(purge.Sources) == 0 || pre.For(purge.Signatures) == 0 ||
		pre.For(purge.Pubkeys) == 0 || pre.For(purge.SigIngest) == 0 {
		t.Fatalf("seed did not land everywhere: %+v", pre)
	}

	if err := purge.Apply(ctx, conns(t), purge.All()); err != nil {
		t.Fatalf("Apply: %v", err)
	}

	post, err := purge.Count(ctx, conns(t))
	if err != nil {
		t.Fatalf("Count post-apply: %v", err)
	}
	if post.Total() != 0 {
		t.Fatalf("Apply left non-zero counts: %+v", post)
	}
}

func TestPurgeCoversKeyBreakClass(t *testing.T) {
	ctx := context.Background()
	t.Cleanup(func() {
		if err := purge.Apply(ctx, conns(t), purge.All()); err != nil {
			t.Errorf("cleanup purge: %v", err)
		}
	})
	seedPGKeyBreakClass(t, ctx)

	pre, err := purge.Count(ctx, conns(t))
	if err != nil {
		t.Fatalf("Count pre-apply: %v", err)
	}
	if pre.For(purge.KeyBreakClass) == 0 {
		t.Fatalf("key_break_class not counted pre-apply: %+v", pre)
	}

	if err := purge.Apply(ctx, conns(t), purge.All()); err != nil {
		t.Fatalf("Apply: %v", err)
	}

	post, err := purge.Count(ctx, conns(t))
	if err != nil {
		t.Fatalf("Count post-apply: %v", err)
	}
	if post.For(purge.KeyBreakClass) != 0 {
		t.Fatalf("Apply left key_break_class behind: %+v", post)
	}
	if post.Total() != 0 {
		t.Fatalf("Apply(All) left a non-zero total: %+v", post)
	}
}

func TestPurgeClearsSourceStats(t *testing.T) {
	ctx := context.Background()
	t.Cleanup(func() {
		if err := purge.Apply(ctx, conns(t), purge.All()); err != nil {
			t.Errorf("cleanup purge: %v", err)
		}
	})
	if _, err := pgPool.Exec(ctx,
		`INSERT INTO bn.source_stats (source, signatures, keys) VALUES ('bitcoin', 100, 5)`); err != nil {
		t.Fatalf("seed source_stats: %v", err)
	}
	pre, err := purge.Count(ctx, conns(t))
	if err != nil {
		t.Fatalf("Count pre-apply: %v", err)
	}
	if pre.For(purge.SourceStats) != 1 {
		t.Fatalf("seed did not land: source_stats count = %d, want 1", pre.For(purge.SourceStats))
	}
	if err := purge.Apply(ctx, conns(t), purge.All()); err != nil {
		t.Fatalf("Apply: %v", err)
	}
	post, err := purge.Count(ctx, conns(t))
	if err != nil {
		t.Fatalf("Count post-apply: %v", err)
	}
	if post.For(purge.SourceStats) != 0 {
		t.Fatalf("Apply left source_stats behind: %d", post.For(purge.SourceStats))
	}
}

func TestPurgeClearsTargetingWithSourceFK(t *testing.T) {
	ctx := context.Background()
	t.Cleanup(func() {
		if err := purge.Apply(ctx, conns(t), purge.All()); err != nil {
			t.Errorf("cleanup purge: %v", err)
		}
	})
	seedPGTargeting(t, ctx)

	pre, err := purge.Count(ctx, conns(t))
	if err != nil {
		t.Fatalf("Count pre-apply: %v", err)
	}
	if pre.For(purge.AttackTargeting) == 0 || pre.For(purge.AttackTargetingLog) == 0 {
		t.Fatalf("seed did not land: targeting=%d log=%d",
			pre.For(purge.AttackTargeting), pre.For(purge.AttackTargetingLog))
	}

	if err := purge.Apply(ctx, conns(t), purge.All()); err != nil {
		t.Fatalf("Apply with targeting rows present: %v", err)
	}

	post, err := purge.Count(ctx, conns(t))
	if err != nil {
		t.Fatalf("Count post-apply: %v", err)
	}
	if post.For(purge.AttackTargeting) != 0 || post.For(purge.AttackTargetingLog) != 0 {
		t.Errorf("targeting not cleared: targeting=%d log=%d",
			post.For(purge.AttackTargeting), post.For(purge.AttackTargetingLog))
	}
	if post.For(purge.Sources) != 0 {
		t.Errorf("registered source not cleared: %d", post.For(purge.Sources))
	}
}

func TestPurgeClearsScheduleCoverageWithSourceFK(t *testing.T) {
	ctx := context.Background()
	t.Cleanup(func() {
		if err := purge.Apply(ctx, conns(t), purge.All()); err != nil {
			t.Errorf("cleanup purge: %v", err)
		}
	})
	seedPGScheduleCoverage(t, ctx)

	pre, err := purge.Count(ctx, conns(t))
	if err != nil {
		t.Fatalf("Count pre-apply: %v", err)
	}
	if pre.For(purge.ScheduleCoverage) == 0 {
		t.Fatalf("seed did not land: schedule_coverage=%d", pre.For(purge.ScheduleCoverage))
	}

	if err := purge.Apply(ctx, conns(t), purge.All()); err != nil {
		t.Fatalf("Apply with schedule_coverage rows present: %v", err)
	}

	post, err := purge.Count(ctx, conns(t))
	if err != nil {
		t.Fatalf("Count post-apply: %v", err)
	}
	if post.For(purge.ScheduleCoverage) != 0 {
		t.Errorf("schedule_coverage not cleared: %d", post.For(purge.ScheduleCoverage))
	}
	if post.For(purge.Sources) != 0 {
		t.Errorf("registered source not cleared: %d", post.For(purge.Sources))
	}
}

func TestPurgeClearsNonceRegistry(t *testing.T) {
	ctx := context.Background()
	t.Cleanup(func() {
		if err := purge.Apply(ctx, conns(t), purge.All()); err != nil {
			t.Errorf("cleanup purge: %v", err)
		}
	})
	seedRegistry(t, ctx)

	pre, err := purge.Count(ctx, conns(t))
	if err != nil {
		t.Fatalf("Count pre-apply: %v", err)
	}
	if pre.For(purge.NonceRegistry) == 0 {
		t.Fatalf("registry seed did not land: %+v", pre)
	}

	if err := purge.Apply(ctx, conns(t), purge.All()); err != nil {
		t.Fatalf("Apply: %v", err)
	}

	post, err := purge.Count(ctx, conns(t))
	if err != nil {
		t.Fatalf("Count post-apply: %v", err)
	}
	if post.For(purge.NonceRegistry) != 0 {
		t.Errorf("nonce registry not cleared: %d", post.For(purge.NonceRegistry))
	}
}

func TestParseSelection(t *testing.T) {
	all := purge.Surfaces()
	tables := []purge.Surface{
		purge.Keys, purge.AttackParams, purge.Sources,
		purge.Pubkeys, purge.Signatures, purge.KeyBreakClass,
	}
	queues := []purge.Surface{purge.SigIngest, purge.AttackScheduled, purge.AttackResult}

	t.Run("empty both selects all", func(t *testing.T) {
		sel, err := purge.ParseSelection(nil, nil)
		if err != nil {
			t.Fatalf("ParseSelection: %v", err)
		}
		for _, s := range all {
			if !sel.Has(s) {
				t.Errorf("All() missing %s", s)
			}
		}
	})

	t.Run("only selects exactly the listed surfaces", func(t *testing.T) {
		sel, err := purge.ParseSelection([]string{"sources", "attack.scheduled"}, nil)
		if err != nil {
			t.Fatalf("ParseSelection: %v", err)
		}
		want := map[purge.Surface]bool{purge.Sources: true, purge.AttackScheduled: true}
		for _, s := range all {
			if sel.Has(s) != want[s] {
				t.Errorf("Has(%s)=%v, want %v", s, sel.Has(s), want[s])
			}
		}
	})

	t.Run("except selects all but the listed", func(t *testing.T) {
		sel, err := purge.ParseSelection(nil, []string{"signatures", "pubkeys"})
		if err != nil {
			t.Fatalf("ParseSelection: %v", err)
		}
		for _, s := range all {
			excluded := s == purge.Signatures || s == purge.Pubkeys
			if sel.Has(s) == excluded {
				t.Errorf("Has(%s)=%v, want %v", s, sel.Has(s), !excluded)
			}
		}
	})

	t.Run("group pg expands to all tables only", func(t *testing.T) {
		sel, err := purge.ParseSelection([]string{"pg"}, nil)
		if err != nil {
			t.Fatalf("ParseSelection: %v", err)
		}
		for _, s := range tables {
			if !sel.Has(s) {
				t.Errorf("pg missing table %s", s)
			}
		}
		for _, s := range queues {
			if sel.Has(s) {
				t.Errorf("pg should not include queue %s", s)
			}
		}
	})

	t.Run("group queues expands to all queues only", func(t *testing.T) {
		sel, err := purge.ParseSelection([]string{"queues"}, nil)
		if err != nil {
			t.Fatalf("ParseSelection: %v", err)
		}
		for _, s := range queues {
			if !sel.Has(s) {
				t.Errorf("queues missing %s", s)
			}
		}
		for _, s := range tables {
			if sel.Has(s) {
				t.Errorf("queues should not include table %s", s)
			}
		}
	})

	t.Run("except a group alias keeps the other group", func(t *testing.T) {
		sel, err := purge.ParseSelection(nil, []string{"queues"})
		if err != nil {
			t.Fatalf("ParseSelection: %v", err)
		}
		for _, s := range tables {
			if !sel.Has(s) {
				t.Errorf("--except queues should keep table %s", s)
			}
		}
		for _, s := range queues {
			if sel.Has(s) {
				t.Errorf("--except queues should drop queue %s", s)
			}
		}
	})

	t.Run("only and except are mutually exclusive", func(t *testing.T) {
		if _, err := purge.ParseSelection([]string{"sources"}, []string{"keys"}); err == nil {
			t.Errorf("expected error when both --only and --except are set")
		}
	})

	t.Run("unknown token is rejected", func(t *testing.T) {
		if _, err := purge.ParseSelection([]string{"bogus"}, nil); err == nil {
			t.Errorf("expected error for unknown token")
		}
	})

	t.Run("empty token is rejected", func(t *testing.T) {
		if _, err := purge.ParseSelection([]string{"sources", ""}, nil); err == nil {
			t.Errorf("expected error for empty token")
		}
	})
}

func TestApplyPreservesSourcesSentinel(t *testing.T) {
	ctx := context.Background()
	t.Cleanup(func() {
		if err := purge.Apply(ctx, conns(t), purge.All()); err != nil {
			t.Errorf("cleanup purge: %v", err)
		}
	})
	seedPGSources(t, ctx)

	pre := sentinelCount(t, ctx)
	if pre == 0 {
		t.Fatalf("expected the @pooled sentinel (installed by migration) to exist pre-apply")
	}
	if err := purge.Apply(ctx, conns(t), purge.All()); err != nil {
		t.Fatalf("Apply: %v", err)
	}
	if post := sentinelCount(t, ctx); post != pre {
		t.Errorf("Apply changed the @-prefix sentinel count: pre=%d post=%d (must be preserved)", pre, post)
	}
}

func TestApplyOnlyClearsSelectedSurfaces(t *testing.T) {
	ctx := context.Background()
	t.Cleanup(func() {
		if err := purge.Apply(ctx, conns(t), purge.All()); err != nil {
			t.Errorf("cleanup purge: %v", err)
		}
	})

	seedPGSources(t, ctx)
	seedPGSignature(t, ctx)
	seedQueue(t, purge.SigIngest)
	seedQueue(t, purge.AttackScheduled)

	pre, err := purge.Count(ctx, conns(t))
	if err != nil {
		t.Fatalf("Count pre-apply: %v", err)
	}
	for _, s := range []purge.Surface{
		purge.Sources, purge.Signatures, purge.SigIngest, purge.AttackScheduled,
	} {
		if pre.For(s) == 0 {
			t.Fatalf("seed did not land for %s: %+v", s, pre)
		}
	}

	sel, err := purge.ParseSelection([]string{"sources", "attack.scheduled"}, nil)
	if err != nil {
		t.Fatalf("ParseSelection: %v", err)
	}
	if err := purge.Apply(ctx, conns(t), sel); err != nil {
		t.Fatalf("Apply: %v", err)
	}

	post, err := purge.Count(ctx, conns(t))
	if err != nil {
		t.Fatalf("Count post-apply: %v", err)
	}
	if post.For(purge.Sources) != 0 {
		t.Errorf("sources not cleared: %d", post.For(purge.Sources))
	}
	if post.For(purge.AttackScheduled) != 0 {
		t.Errorf("attack.scheduled not drained: %d", post.For(purge.AttackScheduled))
	}
	if post.For(purge.Signatures) == 0 {
		t.Errorf("signatures wrongly cleared by a sources-only purge")
	}
	if post.For(purge.SigIngest) == 0 {
		t.Errorf("sig.ingest wrongly drained by an attack.scheduled-only purge")
	}
}

func TestSelectedTotalCountsOnlySelected(t *testing.T) {
	ctx := context.Background()
	t.Cleanup(func() {
		if err := purge.Apply(ctx, conns(t), purge.All()); err != nil {
			t.Errorf("cleanup purge: %v", err)
		}
	})
	seedPGSignature(t, ctx)

	counts, err := purge.Count(ctx, conns(t))
	if err != nil {
		t.Fatalf("Count: %v", err)
	}
	if counts.Total() == 0 {
		t.Fatalf("seed did not land: %+v", counts)
	}

	emptySel, err := purge.ParseSelection([]string{"keys"}, nil)
	if err != nil {
		t.Fatalf("ParseSelection: %v", err)
	}
	if got := counts.SelectedTotal(emptySel); got != 0 {
		t.Errorf("SelectedTotal(keys)=%d, want 0 (only signatures seeded)", got)
	}

	popSel, err := purge.ParseSelection([]string{"signatures"}, nil)
	if err != nil {
		t.Fatalf("ParseSelection: %v", err)
	}
	if got, want := counts.SelectedTotal(popSel), counts.For(purge.Signatures); got != want {
		t.Errorf("SelectedTotal(signatures)=%d, want %d", got, want)
	}
}

func TestApplyIsIdempotentOnEmptyState(t *testing.T) {
	ctx := context.Background()
	if err := purge.Apply(ctx, conns(t), purge.All()); err != nil {
		t.Fatalf("Apply on empty state: %v", err)
	}
	if err := purge.Apply(ctx, conns(t), purge.All()); err != nil {
		t.Fatalf("Apply re-run: %v", err)
	}
}

func TestValidateConnsErrorsOnMissingDependency(t *testing.T) {
	ctx := context.Background()
	for name, mut := range map[string]func(*purge.Conns){
		"missing PG":           func(c *purge.Conns) { c.PG = nil },
		"missing AMQP":         func(c *purge.Conns) { c.AMQP = nil },
		"missing CH":           func(c *purge.Conns) { c.CH = nil },
		"missing BrokerQueues": func(c *purge.Conns) { c.BrokerQueues = nil },
	} {
		t.Run(name, func(t *testing.T) {
			c := conns(t)
			mut(&c)
			if _, err := purge.Count(ctx, c); err == nil {
				t.Errorf("Count(%s) returned nil error", name)
			}
			if err := purge.Apply(ctx, c, purge.All()); err == nil {
				t.Errorf("Apply(%s) returned nil error", name)
			}
		})
	}
}

func TestPurgeCoversDiscoveredShards(t *testing.T) {
	ctx := context.Background()
	shards := []string{"attack.scheduled.1", "attack.scheduled.2", "attack.result.1"}
	for _, q := range shards {
		if _, err := amqpCh.QueueDeclare(q, true, false, false, false, nil); err != nil {
			t.Fatalf("declare %s: %v", q, err)
		}
		q := q
		t.Cleanup(func() { _, _ = amqpCh.QueueDelete(q, false, false, false) })
	}
	if err := amqpCh.PublishWithContext(ctx, "", "attack.scheduled.1", false, false,
		amqp.Publishing{Body: []byte("x")}); err != nil {
		t.Fatalf("publish to shard: %v", err)
	}

	brokerQueues := append(append([]string{}, testBrokerQueues...), shards...)
	c := purge.Conns{PG: pgPool, AMQP: amqpCh, CH: &fakeCHLedger{}, BrokerQueues: brokerQueues, Registry: testRegistry}

	var got int64
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		counts, err := purge.Count(ctx, c)
		if err != nil {
			t.Fatalf("Count: %v", err)
		}
		if got = counts.For(purge.AttackScheduled); got >= 1 {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	if got < 1 {
		t.Fatalf("Count(AttackScheduled) = %d, want >=1 (the message on attack.scheduled.1); discovery missed the shard", got)
	}

	if err := purge.Apply(ctx, c, purge.All()); err != nil {
		t.Fatalf("Apply: %v", err)
	}
	counts, err := purge.Count(ctx, c)
	if err != nil {
		t.Fatalf("Count after apply: %v", err)
	}
	if counts.For(purge.AttackScheduled) != 0 {
		t.Errorf("after purge, AttackScheduled = %d, want 0 (every shard drained)", counts.For(purge.AttackScheduled))
	}
}

func seedPGSources(t *testing.T, ctx context.Context) {
	t.Helper()
	_, err := pgPool.Exec(ctx,
		`INSERT INTO bn.sources (source, normalized, description) VALUES ($1, $2, $3)
		 ON CONFLICT (source) DO NOTHING`,
		"verify-test", false, "")
	if err != nil {
		t.Fatalf("seed pg sources: %v", err)
	}
}

func seedPGSignature(t *testing.T, ctx context.Context) {
	t.Helper()
	var keyID int64
	if err := pgPool.QueryRow(ctx,
		`INSERT INTO bn.pubkeys (pubkey, curve, algo) VALUES ($1, 1, 1) RETURNING key_id`,
		[]byte("purge-pubkey")).Scan(&keyID); err != nil {
		t.Fatalf("seed pg pubkeys: %v", err)
	}
	if _, err := pgPool.Exec(ctx,
		`INSERT INTO bn.signatures (key_id, r, s, msg_hash, source, ingest_seq)
		 VALUES ($1, $2, $3, $4, 'verify-test', 1)`,
		keyID, []byte("r"), []byte("s"), []byte("h")); err != nil {
		t.Fatalf("seed pg signatures: %v", err)
	}
}

func seedPGTargeting(t *testing.T, ctx context.Context) {
	t.Helper()
	seedPGSources(t, ctx)
	if _, err := pgPool.Exec(ctx,
		`INSERT INTO bn.attack_targeting (source, bias_type, position, enabled, window_mode)
		 VALUES ('verify-test', 'zero', 'prefix', true, 'slide')`); err != nil {
		t.Fatalf("seed attack_targeting: %v", err)
	}
	if _, err := pgPool.Exec(ctx,
		`INSERT INTO bn.attack_targeting_log (source, bias_type, position, action)
		 VALUES ('verify-test', 'zero', 'prefix', 'enable')`); err != nil {
		t.Fatalf("seed attack_targeting_log: %v", err)
	}
}

func seedPGScheduleCoverage(t *testing.T, ctx context.Context) {
	t.Helper()
	seedPGSources(t, ctx)
	if _, err := pgPool.Exec(ctx,
		`INSERT INTO bn.schedule_coverage
			(curve, algo, source, bias_type, position, window_mode, last_key_id)
		 VALUES (1, 1, 'verify-test', 'zero', 'prefix', 'tile', 100)`); err != nil {
		t.Fatalf("seed schedule_coverage: %v", err)
	}
}

func seedRegistry(t *testing.T, ctx context.Context) {
	t.Helper()
	if err := testRegistry.SeedSmallNonces([]nonceregistry.SmallNoncePoint{
		{Curve: 1, R: []byte("seed-point"), K: 5},
	}); err != nil {
		t.Fatalf("seed registry small-nonce point: %v", err)
	}
	if _, err := testRegistry.GetOrInsert(1, 42, [][]byte{[]byte("observation")}); err != nil {
		t.Fatalf("seed registry observation: %v", err)
	}
}

func seedPGKeyBreakClass(t *testing.T, ctx context.Context) {
	t.Helper()
	if _, err := pgPool.Exec(ctx,
		`INSERT INTO bn.key_break_class (pubkey, source, class, replay)
		 VALUES ($1, 'verify-test', 1, NULL)`,
		[]byte("rec-pubkey")); err != nil {
		t.Fatalf("seed pg key_break_class: %v", err)
	}
}

func sentinelCount(t *testing.T, ctx context.Context) int64 {
	t.Helper()
	var n int64
	if err := pgPool.QueryRow(ctx,
		`SELECT count(*) FROM bn.sources WHERE source LIKE '@%'`).Scan(&n); err != nil {
		t.Fatalf("count sentinel sources: %v", err)
	}
	return n
}

func seedQueue(t *testing.T, queue purge.Surface) {
	t.Helper()
	if err := amqpCh.Publish("", string(queue), false, false, amqp.Publishing{
		ContentType: "application/octet-stream",
		Body:        []byte("test"),
	}); err != nil {
		t.Fatalf("publish to %s: %v", queue, err)
	}
}

func markRegistryRebuilt(t *testing.T, ctx context.Context) {
	t.Helper()
	if _, err := pgPool.Exec(ctx,
		`UPDATE bn.registry_state
		    SET needs_rebuild = FALSE, running = TRUE, host_boot_id = 'boot-test' WHERE singleton`); err != nil {
		t.Fatalf("mark registry rebuilt: %v", err)
	}
}

func registryNeedsRebuild(t *testing.T, ctx context.Context) bool {
	t.Helper()
	var needs bool
	if err := pgPool.QueryRow(ctx,
		`SELECT needs_rebuild FROM bn.registry_state WHERE singleton`).Scan(&needs); err != nil {
		t.Fatalf("read registry state: %v", err)
	}
	return needs
}

func TestPurgeOnlyNonceRegistryAlsoRequiresRebuild(t *testing.T) {
	ctx := context.Background()
	t.Cleanup(func() {
		if err := purge.Apply(ctx, conns(t), purge.All()); err != nil {
			t.Errorf("cleanup purge: %v", err)
		}
	})
	seedRegistry(t, ctx)
	markRegistryRebuilt(t, ctx)

	sel, err := purge.ParseSelection([]string{string(purge.NonceRegistry)}, nil)
	if err != nil {
		t.Fatalf("ParseSelection: %v", err)
	}
	if sel.Has(purge.RegistryState) {
		t.Fatalf("test premise: the selection must NOT name registry_state, else the "+
			"coupling under test is not exercised: %v", sel)
	}
	if err := purge.Apply(ctx, conns(t), sel); err != nil {
		t.Fatalf("Apply: %v", err)
	}

	if !registryNeedsRebuild(t, ctx) {
		t.Error("needs_rebuild = false over an emptied registry: the next boot would consume " +
			"against a store holding nothing and never repair it")
	}
}

func TestCountReportsDirtyRegistryState(t *testing.T) {
	ctx := context.Background()
	t.Cleanup(func() {
		if err := purge.Apply(ctx, conns(t), purge.All()); err != nil {
			t.Errorf("cleanup purge: %v", err)
		}
	})
	for _, tc := range []struct {
		name string
		set  string
	}{
		{"rebuild settled", `needs_rebuild = FALSE, running = FALSE, host_boot_id = ''`},
		{"session running", `needs_rebuild = TRUE, running = TRUE, host_boot_id = 'boot-x'`},
		{"host id retained", `needs_rebuild = TRUE, running = FALSE, host_boot_id = 'boot-x'`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := pgPool.Exec(ctx,
				`UPDATE bn.registry_state SET `+tc.set+` WHERE singleton`); err != nil {
				t.Fatalf("set state: %v", err)
			}
			counts, err := purge.Count(ctx, conns(t))
			if err != nil {
				t.Fatalf("Count: %v", err)
			}
			if got := counts.For(purge.RegistryState); got != 1 {
				t.Errorf("Count.For(registry_state) = %d over a dirty marker, want 1: the "+
					"dry-run census would under-report it", got)
			}
			sel, err := purge.ParseSelection([]string{string(purge.RegistryState)}, nil)
			if err != nil {
				t.Fatalf("ParseSelection: %v", err)
			}
			if got := counts.SelectedTotal(sel); got == 0 {
				t.Error("SelectedTotal(--only registry_state) = 0 over a dirty marker: " +
					"`bn purge --apply` would short-circuit with \"nothing to delete\" and never reset it")
			}
		})
	}
}

func TestCountReportsCleanRegistryStateAsZero(t *testing.T) {
	ctx := context.Background()
	if err := purge.Apply(ctx, conns(t), purge.All()); err != nil {
		t.Fatalf("reset: %v", err)
	}
	counts, err := purge.Count(ctx, conns(t))
	if err != nil {
		t.Fatalf("Count: %v", err)
	}
	if got := counts.For(purge.RegistryState); got != 0 {
		t.Errorf("Count.For(registry_state) = %d on a clean store, want 0", got)
	}
}
