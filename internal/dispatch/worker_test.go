package dispatch_test

import (
	"bytes"
	"context"
	"fmt"
	"log/slog"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	pgx "github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"google.golang.org/protobuf/proto"

	"bn/internal/amqp"
	"bn/internal/dbtest"
	"bn/internal/dispatch"
	pgmig "bn/internal/migrations/pg"
	"bn/internal/pgstore"
	"bn/internal/testsig"
	"bn/internal/window"
	v1 "bn/schemas/gen/go/biased_nonces/v1"
)

var pool *pgxpool.Pool

var dispatchTestPGURL string

func TestMain(m *testing.M) {
	ctx := context.Background()
	pgU, term, err := dbtest.StartPostgres(ctx)
	if err != nil {
		fmt.Fprintln(os.Stderr, "dbtest pg:", err)
		os.Exit(1)
	}
	defer term(ctx)
	os.Exit(run(ctx, pgU, m))
}

func run(ctx context.Context, pgURL string, m *testing.M) int {
	if err := pgmig.Up(ctx, pgURL); err != nil {
		fmt.Fprintln(os.Stderr, "migrate up:", err)
		return 1
	}
	p, err := pgxpool.New(ctx, pgURL)
	if err != nil {
		fmt.Fprintln(os.Stderr, "open pool:", err)
		return 1
	}
	defer p.Close()
	pool = p
	dispatchTestPGURL = pgURL
	return m.Run()
}

type sigReadCounter struct {
	mu sync.Mutex
	n  int
}

func (c *sigReadCounter) bump(sql string) {
	if strings.Contains(sql, "bn.signatures") {
		c.mu.Lock()
		c.n++
		c.mu.Unlock()
	}
}

func (c *sigReadCounter) reset() {
	c.mu.Lock()
	c.n = 0
	c.mu.Unlock()
}

func (c *sigReadCounter) count() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.n
}

func (c *sigReadCounter) TraceQueryStart(ctx context.Context, _ *pgx.Conn, d pgx.TraceQueryStartData) context.Context {
	c.bump(d.SQL)
	return ctx
}
func (c *sigReadCounter) TraceQueryEnd(context.Context, *pgx.Conn, pgx.TraceQueryEndData) {}
func (c *sigReadCounter) TraceBatchStart(ctx context.Context, _ *pgx.Conn, _ pgx.TraceBatchStartData) context.Context {
	return ctx
}
func (c *sigReadCounter) TraceBatchQuery(_ context.Context, _ *pgx.Conn, d pgx.TraceBatchQueryData) {
	c.bump(d.SQL)
}
func (c *sigReadCounter) TraceBatchEnd(context.Context, *pgx.Conn, pgx.TraceBatchEndData) {}

func newTracedPool(t *testing.T, ctx context.Context, tr pgx.QueryTracer) *pgxpool.Pool {
	t.Helper()
	cfg, err := pgxpool.ParseConfig(dispatchTestPGURL)
	if err != nil {
		t.Fatalf("parse traced pool config: %v", err)
	}
	cfg.ConnConfig.Tracer = tr
	p, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		t.Fatalf("open traced pool: %v", err)
	}
	return p
}

type noopDoorbell struct{}

func (noopDoorbell) C() <-chan struct{} { return nil }

type noopMetrics struct{}

func (noopMetrics) ThresholdCrossed(string, int)       {}
func (noopMetrics) Backpressured(string)               {}
func (noopMetrics) ShardFailed()                       {}
func (noopMetrics) PoisonWindow(string, int)           {}
func (noopMetrics) OrphanAxis(int)                     {}
func (noopMetrics) PublishedBytes(string, string, int) {}
func (noopMetrics) BoundaryOverlap(string, int)        {}

func TestNewWorkerValidatesMinPollInterval(t *testing.T) {
	s := pgstore.New(pool)
	pubs := []dispatch.Publisher{&fakePublisher{clear: true}}
	log := slog.New(slog.NewTextHandler(os.Stderr, nil))
	mk := func(min time.Duration) error {
		cfg := dispatch.Config{
			ClaimBatch: 16, BandSize: 128, Lease: 30 * time.Second, MaxRounds: 8,
			PollInterval: time.Second, MinPollInterval: min,
			JobsPerMessage: 32, BatchBudgetUs: 120_000_000, MaxJobBytes: 16 << 20,
		}
		_, err := dispatch.NewWorker(s, pubs, noopDoorbell{}, noopMetrics{}, cfg, log)
		return err
	}
	if err := mk(0); err == nil {
		t.Error("MinPollInterval=0 must be rejected")
	}
	if err := mk(2 * time.Second); err == nil {
		t.Error("MinPollInterval > PollInterval must be rejected")
	}
	if err := mk(100 * time.Millisecond); err != nil {
		t.Errorf("valid MinPollInterval (100ms <= 1s) rejected: %v", err)
	}
	if err := mk(time.Second); err != nil {
		t.Errorf("MinPollInterval == PollInterval must be accepted: %v", err)
	}
}

type recordingMetrics struct {
	mu              sync.Mutex
	backpressure    map[string]int
	shardFailed     int
	poisonWindow    map[string]int
	orphanAxis      int
	publishedBytes  map[[2]string]int
	boundaryOverlap map[string]int
}

func newRecordingMetrics() *recordingMetrics {
	return &recordingMetrics{backpressure: map[string]int{}, poisonWindow: map[string]int{}, publishedBytes: map[[2]string]int{}, boundaryOverlap: map[string]int{}}
}
func (m *recordingMetrics) ThresholdCrossed(string, int) {}
func (m *recordingMetrics) Backpressured(reason string) {
	m.mu.Lock()
	m.backpressure[reason]++
	m.mu.Unlock()
}
func (m *recordingMetrics) ShardFailed() {
	m.mu.Lock()
	m.shardFailed++
	m.mu.Unlock()
}
func (m *recordingMetrics) PoisonWindow(source string, dropped int) {
	m.mu.Lock()
	m.poisonWindow[source] += dropped
	m.mu.Unlock()
}
func (m *recordingMetrics) OrphanAxis(n int) {
	m.mu.Lock()
	m.orphanAxis += n
	m.mu.Unlock()
}
func (m *recordingMetrics) PublishedBytes(source, windowMode string, bytes int) {
	m.mu.Lock()
	m.publishedBytes[[2]string{source, windowMode}] += bytes
	m.mu.Unlock()
}
func (m *recordingMetrics) BoundaryOverlap(source string, sigs int) {
	m.mu.Lock()
	m.boundaryOverlap[source] += sigs
	m.mu.Unlock()
}
func (m *recordingMetrics) boundaryOverlapFor(source string) int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.boundaryOverlap[source]
}
func (m *recordingMetrics) publishedBytesFor(source, windowMode string) int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.publishedBytes[[2]string{source, windowMode}]
}
func (m *recordingMetrics) publishedByteLabels() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return len(m.publishedBytes)
}
func (m *recordingMetrics) orphanAxisCount() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.orphanAxis
}
func (m *recordingMetrics) count(reason string) int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.backpressure[reason]
}
func (m *recordingMetrics) shardFailedCount() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.shardFailed
}
func (m *recordingMetrics) poisonWindowTotal() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	n := 0
	for _, c := range m.poisonWindow {
		n += c
	}
	return n
}

type fakePublisher struct {
	mu        sync.Mutex
	clear     bool
	nack      bool
	nackFirst int
	reserves  int
	bodies    [][]byte
}

func (f *fakePublisher) Reserve(context.Context) (bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.reserves++
	return f.clear, nil
}

func (f *fakePublisher) Publish(_ context.Context, bs [][]byte) (bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.nack {
		return true, nil
	}
	if f.nackFirst > 0 {
		f.nackFirst--
		return true, nil
	}
	f.bodies = append(f.bodies, bs...)
	return false, nil
}

func (f *fakePublisher) published() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.bodies)
}

func (f *fakePublisher) reserveCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.reserves
}

func unpackJobs(t *testing.T, bodies [][]byte) []*v1.AttackJob {
	t.Helper()
	var jobs []*v1.AttackJob
	for _, b := range bodies {
		var batch v1.AttackJobBatch
		if err := proto.Unmarshal(b, &batch); err != nil {
			t.Fatalf("decode published AttackJobBatch: %v", err)
		}
		if len(batch.Jobs) == 0 {
			t.Fatalf("published an empty AttackJobBatch envelope")
		}
		jobs = append(jobs, batch.Jobs...)
	}
	return jobs
}

func TestDispatchWorkerPublishesAndFinalizes(t *testing.T) {
	ctx := context.Background()
	s := pgstore.New(pool)

	const source = "dsptest"
	if _, err := s.RegisterSource(ctx, source, false, "dispatch test"); err != nil {
		t.Fatalf("register source: %v", err)
	}
	if _, err := pool.Exec(ctx, `
		INSERT INTO bn.attack_params
		  (curve, algo, bias_type, bias_position, bias_size, signature_count, reduction, eliminate_alpha, normalized)
		VALUES (1,1,1,1,128,4,'flatter',true,false)`); err != nil {
		t.Fatalf("seed attack param: %v", err)
	}
	if err := s.SetTargetingBatch(ctx, []string{source}, []string{"zero"}, []string{"prefix"},
		true, "", pgstore.WindowPlan{Mode: window.Slide}); err != nil {
		t.Fatalf("enable targeting: %v", err)
	}
	if err := s.RefreshTargeting(ctx); err != nil {
		t.Fatalf("refresh targeting: %v", err)
	}

	pubkey := []byte("pk-dispatch")
	keyID, err := s.GetOrCreateKeyID(ctx, pubkey, v1.Curve_CURVE_SECP256K1, v1.Algo_ALGO_ECDSA)
	if err != nil {
		t.Fatalf("GetOrCreateKeyID: %v", err)
	}
	for i, sig := range testsig.ECDSA(t, 7) {
		if _, err := pool.Exec(ctx,
			`INSERT INTO bn.signatures (key_id, r, s, msg_hash, source, ingest_seq) VALUES ($1,$2,$3,$4,$5,$6)`,
			keyID, sig.R, sig.S, sig.MsgHash, source, int64((i+1)*10)); err != nil {
			t.Fatalf("seed sig %d: %v", i, err)
		}
	}
	if _, err := pool.Exec(ctx,
		`INSERT INTO bn.keys (pubkey, source, curve, algo, signature_count, last_scheduled_signature_count, status)
		 VALUES ($1,$2,1,1,7,0,1)`, pubkey, source); err != nil {
		t.Fatalf("seed key: %v", err)
	}
	if _, err := pool.Exec(ctx,
		`INSERT INTO bn.pending_schedule (key_id, source) VALUES ($1,$2)`, keyID, source); err != nil {
		t.Fatalf("seed pending: %v", err)
	}

	var mu sync.Mutex
	var bodies [][]byte
	pub := func(_ context.Context, bs [][]byte) error {
		mu.Lock()
		bodies = append(bodies, bs...)
		mu.Unlock()
		return nil
	}

	w, err := dispatch.NewWorker(s, []dispatch.Publisher{dispatch.PublishOnly(pub)}, noopDoorbell{}, noopMetrics{},
		dispatch.Config{ClaimBatch: 16, BandSize: 128, Lease: 30 * time.Second, MaxRounds: 8, PollInterval: time.Second, MinPollInterval: 100 * time.Millisecond,
			JobsPerMessage: 32, BatchBudgetUs: 120_000_000, MaxJobBytes: 16 << 20},
		slog.New(slog.NewTextHandler(os.Stderr, nil)))
	if err != nil {
		t.Fatalf("NewWorker: %v", err)
	}

	if _, err := w.Sweep(ctx); err != nil {
		t.Fatalf("Sweep: %v", err)
	}

	mu.Lock()
	defer mu.Unlock()
	jobs := unpackJobs(t, bodies)
	if len(jobs) == 0 {
		t.Fatal("no jobs published")
	}
	totalWindows := 0
	for _, aj := range jobs {
		if len(aj.Params) != 1 || len(aj.Params[0].WindowOffsets) == 0 {
			t.Fatal("published job has no window plan (not windowed)")
		}
		if len(aj.Signatures) == 0 {
			t.Fatal("published job embeds no signatures")
		}
		totalWindows += len(aj.Params[0].WindowOffsets)
	}
	if totalWindows != 4 {
		t.Fatalf("published %d windows, want 4 (slide over count 7, N=4)", totalWindows)
	}

	var pending int
	if err := pool.QueryRow(ctx,
		`SELECT count(*) FROM bn.pending_schedule WHERE key_id=$1 AND source=$2`, keyID, source).Scan(&pending); err != nil {
		t.Fatalf("count pending: %v", err)
	}
	if pending != 0 {
		t.Fatalf("pending rows = %d, want 0 (axis finalized)", pending)
	}
	var last, seq int64
	if err := pool.QueryRow(ctx,
		`SELECT last_scheduled_signature_count, dispatched_through_seq FROM bn.keys WHERE pubkey=$1 AND source=$2`,
		pubkey, source).Scan(&last, &seq); err != nil {
		t.Fatalf("read cursor: %v", err)
	}
	if last != 7 || seq != 70 {
		t.Fatalf("cursor = (%d,%d), want (7,70)", last, seq)
	}
}

func TestDispatchWorkerSkipsBrokenAxis(t *testing.T) {
	ctx := context.Background()
	s := pgstore.New(pool)

	const source = "dsptest-broken"
	if _, err := pool.Exec(ctx,
		`INSERT INTO bn.sources (source, normalized) VALUES ($1, false) ON CONFLICT (source) DO NOTHING`, source); err != nil {
		t.Fatalf("register source: %v", err)
	}
	if _, err := pool.Exec(ctx, `
		INSERT INTO bn.attack_params
		  (curve, algo, bias_type, bias_position, bias_size, signature_count, reduction, eliminate_alpha, normalized)
		VALUES (1,1,1,1,128,4,'flatter',true,false) ON CONFLICT DO NOTHING`); err != nil {
		t.Fatalf("seed attack param: %v", err)
	}
	if err := s.SetTargetingBatch(ctx, []string{source}, []string{"zero"}, []string{"prefix"},
		true, "", pgstore.WindowPlan{Mode: window.Slide}); err != nil {
		t.Fatalf("enable targeting: %v", err)
	}
	if err := s.RefreshTargeting(ctx); err != nil {
		t.Fatalf("refresh targeting: %v", err)
	}

	pubkey := []byte("pk-broken")
	keyID, err := s.GetOrCreateKeyID(ctx, pubkey, v1.Curve_CURVE_SECP256K1, v1.Algo_ALGO_ECDSA)
	if err != nil {
		t.Fatalf("GetOrCreateKeyID: %v", err)
	}
	for i, sig := range testsig.ECDSA(t, 7) {
		if _, err := pool.Exec(ctx,
			`INSERT INTO bn.signatures (key_id, r, s, msg_hash, source, ingest_seq) VALUES ($1,$2,$3,$4,$5,$6)`,
			keyID, sig.R, sig.S, sig.MsgHash, source, int64((i+1)*10)); err != nil {
			t.Fatalf("seed sig %d: %v", i, err)
		}
	}
	if _, err := pool.Exec(ctx,
		`INSERT INTO bn.keys (pubkey, source, curve, algo, signature_count, last_scheduled_signature_count, status)
		 VALUES ($1,$2,1,1,7,0,2)`, pubkey, source); err != nil {
		t.Fatalf("seed broken key: %v", err)
	}
	if _, err := pool.Exec(ctx,
		`INSERT INTO bn.pending_schedule (key_id, source) VALUES ($1,$2)`, keyID, source); err != nil {
		t.Fatalf("seed pending: %v", err)
	}

	var mu sync.Mutex
	var bodies [][]byte
	pub := func(_ context.Context, bs [][]byte) error {
		mu.Lock()
		bodies = append(bodies, bs...)
		mu.Unlock()
		return nil
	}
	w, err := dispatch.NewWorker(s, []dispatch.Publisher{dispatch.PublishOnly(pub)}, noopDoorbell{}, noopMetrics{},
		dispatch.Config{ClaimBatch: 16, BandSize: 128, Lease: 30 * time.Second, MaxRounds: 8, PollInterval: time.Second, MinPollInterval: 100 * time.Millisecond,
			JobsPerMessage: 32, BatchBudgetUs: 120_000_000, MaxJobBytes: 16 << 20},
		slog.New(slog.NewTextHandler(os.Stderr, nil)))
	if err != nil {
		t.Fatalf("NewWorker: %v", err)
	}
	if _, err := w.Sweep(ctx); err != nil {
		t.Fatalf("Sweep: %v", err)
	}

	mu.Lock()
	nPublished := len(bodies)
	mu.Unlock()
	if nPublished != 0 {
		t.Fatalf("broken axis published %d message bodies, want 0 (the dispatcher must skip a non-ACTIVE axis)", nPublished)
	}
	var pending int
	if err := pool.QueryRow(ctx,
		`SELECT count(*) FROM bn.pending_schedule WHERE key_id=$1 AND source=$2`, keyID, source).Scan(&pending); err != nil {
		t.Fatalf("count pending: %v", err)
	}
	if pending != 0 {
		t.Fatalf("pending rows = %d, want 0 (broken axis still finalized)", pending)
	}
	var last, seq int64
	if err := pool.QueryRow(ctx,
		`SELECT last_scheduled_signature_count, dispatched_through_seq FROM bn.keys WHERE pubkey=$1 AND source=$2`,
		pubkey, source).Scan(&last, &seq); err != nil {
		t.Fatalf("read cursor: %v", err)
	}
	if last != 7 || seq != 70 {
		t.Fatalf("cursor = (%d,%d), want (7,70) (advanced to count/tip even for a broken axis)", last, seq)
	}
}

func TestDispatchWorkerDeletesOrphanAndDispatchesSiblings(t *testing.T) {
	ctx := context.Background()
	s := pgstore.New(pool)
	if _, err := pool.Exec(ctx, "TRUNCATE bn.pending_schedule"); err != nil {
		t.Fatalf("truncate pending: %v", err)
	}

	const source = "dsptest-orphantol"
	seedPending := func(keyID int64) {
		if _, err := pool.Exec(ctx, `INSERT INTO bn.pending_schedule (key_id, source) VALUES ($1,$2)`, keyID, source); err != nil {
			t.Fatalf("seed pending %d: %v", keyID, err)
		}
	}
	pendingExists := func(keyID int64) bool {
		var n int
		if err := pool.QueryRow(ctx, `SELECT count(*) FROM bn.pending_schedule WHERE key_id=$1 AND source=$2`, keyID, source).Scan(&n); err != nil {
			t.Fatalf("count pending %d: %v", keyID, err)
		}
		return n > 0
	}
	if _, err := pool.Exec(ctx,
		`INSERT INTO bn.sources (source, normalized) VALUES ($1, false) ON CONFLICT (source) DO NOTHING`, source); err != nil {
		t.Fatalf("register source: %v", err)
	}
	if _, err := pool.Exec(ctx, `
		INSERT INTO bn.attack_params
		  (curve, algo, bias_type, bias_position, bias_size, signature_count, reduction, eliminate_alpha, normalized)
		VALUES (1,1,1,1,128,4,'flatter',true,false) ON CONFLICT DO NOTHING`); err != nil {
		t.Fatalf("seed attack param: %v", err)
	}
	if err := s.SetTargetingBatch(ctx, []string{source}, []string{"zero"}, []string{"prefix"},
		true, "", pgstore.WindowPlan{Mode: window.Slide}); err != nil {
		t.Fatalf("enable targeting: %v", err)
	}
	if err := s.RefreshTargeting(ctx); err != nil {
		t.Fatalf("refresh targeting: %v", err)
	}

	const goodKeyID, orphanKeyID = int64(6_000_000), int64(6_000_064)
	goodPubkey := []byte("pk-good-orphantol")
	if _, err := pool.Exec(ctx,
		`INSERT INTO bn.pubkeys (key_id, pubkey, curve, algo) OVERRIDING SYSTEM VALUE VALUES ($1,$2,1,1)`,
		goodKeyID, goodPubkey); err != nil {
		t.Fatalf("insert good pubkey: %v", err)
	}
	for i, sig := range testsig.ECDSA(t, 7) {
		if _, err := pool.Exec(ctx,
			`INSERT INTO bn.signatures (key_id, r, s, msg_hash, source, ingest_seq) VALUES ($1,$2,$3,$4,$5,$6)`,
			goodKeyID, sig.R, sig.S, sig.MsgHash, source, int64((i+1)*10)); err != nil {
			t.Fatalf("seed good sig %d: %v", i, err)
		}
	}
	if _, err := pool.Exec(ctx,
		`INSERT INTO bn.keys (pubkey, source, curve, algo, signature_count, last_scheduled_signature_count, status)
		 VALUES ($1,$2,1,1,7,0,1)`, goodPubkey, source); err != nil {
		t.Fatalf("seed good key: %v", err)
	}
	seedPending(goodKeyID)

	seedPending(orphanKeyID)

	var mu sync.Mutex
	var bodies [][]byte
	pub := func(_ context.Context, bs [][]byte) error {
		mu.Lock()
		bodies = append(bodies, bs...)
		mu.Unlock()
		return nil
	}
	m := newRecordingMetrics()
	w, err := dispatch.NewWorker(s, []dispatch.Publisher{dispatch.PublishOnly(pub)}, noopDoorbell{}, m,
		dispatch.Config{ClaimBatch: 16, BandSize: 128, Lease: 30 * time.Second, MaxRounds: 8, PollInterval: time.Second, MinPollInterval: 100 * time.Millisecond,
			JobsPerMessage: 32, BatchBudgetUs: 120_000_000, MaxJobBytes: 16 << 20},
		slog.New(slog.NewTextHandler(os.Stderr, nil)))
	if err != nil {
		t.Fatalf("NewWorker: %v", err)
	}
	if _, err := w.Sweep(ctx); err != nil {
		t.Fatalf("Sweep errored (an orphan must not wedge the sweep): %v", err)
	}

	if m.orphanAxisCount() != 1 {
		t.Fatalf("OrphanAxis = %d, want 1", m.orphanAxisCount())
	}
	if m.shardFailedCount() != 0 {
		t.Fatalf("ShardFailed = %d, want 0 (an orphan must not wedge the shard)", m.shardFailedCount())
	}
	if pendingExists(orphanKeyID) {
		t.Fatalf("orphan pending row was not deleted")
	}

	mu.Lock()
	jobs := unpackJobs(t, bodies)
	mu.Unlock()
	if len(jobs) == 0 {
		t.Fatal("good sibling published no jobs (orphan wedged the batch?)")
	}
	if pendingExists(goodKeyID) {
		t.Fatal("good axis not finalized (its pending row survived)")
	}
	var last, seq int64
	if err := pool.QueryRow(ctx,
		`SELECT last_scheduled_signature_count, dispatched_through_seq FROM bn.keys WHERE pubkey=$1 AND source=$2`,
		goodPubkey, source).Scan(&last, &seq); err != nil {
		t.Fatalf("read good cursor: %v", err)
	}
	if last != 7 || seq != 70 {
		t.Fatalf("good cursor = (%d,%d), want (7,70)", last, seq)
	}
}

func TestDispatchWorkerClampsBandToCount(t *testing.T) {
	ctx := context.Background()
	s := pgstore.New(pool)

	const source = "dsptest-clamp"
	if _, err := pool.Exec(ctx,
		`INSERT INTO bn.sources (source, normalized) VALUES ($1, false) ON CONFLICT (source) DO NOTHING`, source); err != nil {
		t.Fatalf("register source: %v", err)
	}
	if _, err := pool.Exec(ctx, `
		INSERT INTO bn.attack_params
		  (curve, algo, bias_type, bias_position, bias_size, signature_count, reduction, eliminate_alpha, normalized)
		VALUES (1,1,1,1,128,4,'flatter',true,false) ON CONFLICT DO NOTHING`); err != nil {
		t.Fatalf("seed attack param: %v", err)
	}
	if err := s.SetTargetingBatch(ctx, []string{source}, []string{"zero"}, []string{"prefix"},
		true, "", pgstore.WindowPlan{Mode: window.Slide}); err != nil {
		t.Fatalf("enable targeting: %v", err)
	}
	if err := s.RefreshTargeting(ctx); err != nil {
		t.Fatalf("refresh targeting: %v", err)
	}

	pubkey := []byte("pk-clamp")
	keyID, err := s.GetOrCreateKeyID(ctx, pubkey, v1.Curve_CURVE_SECP256K1, v1.Algo_ALGO_ECDSA)
	if err != nil {
		t.Fatalf("GetOrCreateKeyID: %v", err)
	}
	for i, sig := range testsig.ECDSA(t, 10) {
		if _, err := pool.Exec(ctx,
			`INSERT INTO bn.signatures (key_id, r, s, msg_hash, source, ingest_seq) VALUES ($1,$2,$3,$4,$5,$6)`,
			keyID, sig.R, sig.S, sig.MsgHash, source, int64((i+1)*10)); err != nil {
			t.Fatalf("seed sig %d: %v", i, err)
		}
	}
	if _, err := pool.Exec(ctx,
		`INSERT INTO bn.keys (pubkey, source, curve, algo, signature_count, last_scheduled_signature_count, status)
		 VALUES ($1,$2,1,1,7,0,1)`, pubkey, source); err != nil {
		t.Fatalf("seed key: %v", err)
	}
	if _, err := pool.Exec(ctx,
		`INSERT INTO bn.pending_schedule (key_id, source) VALUES ($1,$2)`, keyID, source); err != nil {
		t.Fatalf("seed pending: %v", err)
	}

	var mu sync.Mutex
	var bodies [][]byte
	pub := func(_ context.Context, bs [][]byte) error {
		mu.Lock()
		bodies = append(bodies, bs...)
		mu.Unlock()
		return nil
	}
	w, err := dispatch.NewWorker(s, []dispatch.Publisher{dispatch.PublishOnly(pub)}, noopDoorbell{}, noopMetrics{},
		dispatch.Config{ClaimBatch: 16, BandSize: 128, Lease: 30 * time.Second, MaxRounds: 8, PollInterval: time.Second, MinPollInterval: 100 * time.Millisecond,
			JobsPerMessage: 32, BatchBudgetUs: 120_000_000, MaxJobBytes: 16 << 20},
		slog.New(slog.NewTextHandler(os.Stderr, nil)))
	if err != nil {
		t.Fatalf("NewWorker: %v", err)
	}
	if _, err := w.Sweep(ctx); err != nil {
		t.Fatalf("Sweep: %v", err)
	}

	mu.Lock()
	defer mu.Unlock()
	totalWindows := 0
	for _, aj := range unpackJobs(t, bodies) {
		if len(aj.Params) == 1 {
			totalWindows += len(aj.Params[0].WindowOffsets)
		}
	}
	if totalWindows != 4 {
		t.Fatalf("published %d windows, want 4 (clamped to count 7, N=4) — the band was NOT clamped to the plan-time count", totalWindows)
	}
	var last, seq int64
	if err := pool.QueryRow(ctx,
		`SELECT last_scheduled_signature_count, dispatched_through_seq FROM bn.keys WHERE pubkey=$1 AND source=$2`,
		pubkey, source).Scan(&last, &seq); err != nil {
		t.Fatalf("read cursor: %v", err)
	}
	if last != 7 || seq != 70 {
		t.Fatalf("cursor = (%d,%d), want (7,70) — the watermark advanced past the plan-time count", last, seq)
	}
}

func TestDispatchWorkerSweepPublishesAcrossShards(t *testing.T) {
	ctx := context.Background()
	s := pgstore.New(pool)

	const source = "dsptest-cont"
	if _, err := s.RegisterSource(ctx, source, false, "continuous sweep test"); err != nil {
		t.Fatalf("register source: %v", err)
	}
	if _, err := pool.Exec(ctx, `
		INSERT INTO bn.attack_params
		  (curve, algo, bias_type, bias_position, bias_size, signature_count, reduction, eliminate_alpha, normalized)
		VALUES (1,1,1,1,128,4,'flatter',true,false) ON CONFLICT DO NOTHING`); err != nil {
		t.Fatalf("seed attack param: %v", err)
	}
	if err := s.SetTargetingBatch(ctx, []string{source}, []string{"zero"}, []string{"prefix"},
		true, "", pgstore.WindowPlan{Mode: window.Slide}); err != nil {
		t.Fatalf("enable targeting: %v", err)
	}
	if err := s.RefreshTargeting(ctx); err != nil {
		t.Fatalf("refresh targeting: %v", err)
	}

	pubkey := []byte("pk-cont")
	keyID, err := s.GetOrCreateKeyID(ctx, pubkey, v1.Curve_CURVE_SECP256K1, v1.Algo_ALGO_ECDSA)
	if err != nil {
		t.Fatalf("GetOrCreateKeyID: %v", err)
	}
	for i, sig := range testsig.ECDSA(t, 7) {
		if _, err := pool.Exec(ctx,
			`INSERT INTO bn.signatures (key_id, r, s, msg_hash, source, ingest_seq) VALUES ($1,$2,$3,$4,$5,$6)`,
			keyID, sig.R, sig.S, sig.MsgHash, source, int64((i+1)*10)); err != nil {
			t.Fatalf("seed sig %d: %v", i, err)
		}
	}
	if _, err := pool.Exec(ctx,
		`INSERT INTO bn.keys (pubkey, source, curve, algo, signature_count, last_scheduled_signature_count, status)
		 VALUES ($1,$2,1,1,7,0,1)`, pubkey, source); err != nil {
		t.Fatalf("seed key: %v", err)
	}
	if _, err := pool.Exec(ctx,
		`INSERT INTO bn.pending_schedule (key_id, source) VALUES ($1,$2)`, keyID, source); err != nil {
		t.Fatalf("seed pending: %v", err)
	}

	var mu sync.Mutex
	var bodies [][]byte
	pub := func(_ context.Context, bs [][]byte) error {
		mu.Lock()
		bodies = append(bodies, bs...)
		mu.Unlock()
		return nil
	}
	w, err := dispatch.NewWorker(s, []dispatch.Publisher{dispatch.PublishOnly(pub)}, noopDoorbell{}, noopMetrics{},
		dispatch.Config{ClaimBatch: 16, BandSize: 128, Lease: 30 * time.Second, MaxRounds: 8, PollInterval: time.Second, MinPollInterval: 100 * time.Millisecond,
			JobsPerMessage: 32, BatchBudgetUs: 120_000_000, MaxJobBytes: 16 << 20},
		slog.New(slog.NewTextHandler(os.Stderr, nil)))
	if err != nil {
		t.Fatalf("NewWorker: %v", err)
	}
	if _, err := w.Sweep(ctx); err != nil {
		t.Fatalf("Sweep: %v", err)
	}

	mu.Lock()
	totalWindows := 0
	for _, aj := range unpackJobs(t, bodies) {
		if len(aj.Params) == 1 {
			totalWindows += len(aj.Params[0].WindowOffsets)
		}
	}
	mu.Unlock()
	if totalWindows != 4 {
		t.Fatalf("Sweep published %d windows, want 4", totalWindows)
	}
	var pending int
	if err := pool.QueryRow(ctx,
		`SELECT count(*) FROM bn.pending_schedule WHERE key_id=$1 AND source=$2`, keyID, source).Scan(&pending); err != nil {
		t.Fatalf("count pending: %v", err)
	}
	if pending != 0 {
		t.Fatalf("pending rows = %d, want 0 (claim finalized)", pending)
	}
	var last, seq int64
	if err := pool.QueryRow(ctx,
		`SELECT last_scheduled_signature_count, dispatched_through_seq FROM bn.keys WHERE pubkey=$1 AND source=$2`,
		pubkey, source).Scan(&last, &seq); err != nil {
		t.Fatalf("read cursor: %v", err)
	}
	if last != 7 || seq != 70 {
		t.Fatalf("cursor = (%d,%d), want (7,70)", last, seq)
	}
}

func TestDispatchWorkerSweepBackpressure(t *testing.T) {
	ctx := context.Background()
	s := pgstore.New(pool)

	const source = "dsptest-cont-bp"
	if _, err := s.RegisterSource(ctx, source, false, "continuous sweep backpressure"); err != nil {
		t.Fatalf("register source: %v", err)
	}
	if _, err := pool.Exec(ctx, `
		INSERT INTO bn.attack_params
		  (curve, algo, bias_type, bias_position, bias_size, signature_count, reduction, eliminate_alpha, normalized)
		VALUES (1,1,1,1,128,4,'flatter',true,false) ON CONFLICT DO NOTHING`); err != nil {
		t.Fatalf("seed attack param: %v", err)
	}
	if err := s.SetTargetingBatch(ctx, []string{source}, []string{"zero"}, []string{"prefix"},
		true, "", pgstore.WindowPlan{Mode: window.Slide}); err != nil {
		t.Fatalf("enable targeting: %v", err)
	}
	if err := s.RefreshTargeting(ctx); err != nil {
		t.Fatalf("refresh targeting: %v", err)
	}

	pubkey := []byte("pk-cont-bp")
	keyID, err := s.GetOrCreateKeyID(ctx, pubkey, v1.Curve_CURVE_SECP256K1, v1.Algo_ALGO_ECDSA)
	if err != nil {
		t.Fatalf("GetOrCreateKeyID: %v", err)
	}
	for i, sig := range testsig.ECDSA(t, 7) {
		if _, err := pool.Exec(ctx,
			`INSERT INTO bn.signatures (key_id, r, s, msg_hash, source, ingest_seq) VALUES ($1,$2,$3,$4,$5,$6)`,
			keyID, sig.R, sig.S, sig.MsgHash, source, int64((i+1)*10)); err != nil {
			t.Fatalf("seed sig %d: %v", i, err)
		}
	}
	if _, err := pool.Exec(ctx,
		`INSERT INTO bn.keys (pubkey, source, curve, algo, signature_count, last_scheduled_signature_count, status)
		 VALUES ($1,$2,1,1,7,0,1)`, pubkey, source); err != nil {
		t.Fatalf("seed key: %v", err)
	}
	if _, err := pool.Exec(ctx,
		`INSERT INTO bn.pending_schedule (key_id, source) VALUES ($1,$2)`, keyID, source); err != nil {
		t.Fatalf("seed pending: %v", err)
	}

	pub := func(_ context.Context, _ [][]byte) error { return amqp.ErrNacked }
	w, err := dispatch.NewWorker(s, []dispatch.Publisher{dispatch.PublishOnly(pub)}, noopDoorbell{}, noopMetrics{},
		dispatch.Config{ClaimBatch: 16, BandSize: 128, Lease: 30 * time.Second, MaxRounds: 8, PollInterval: time.Second, MinPollInterval: 100 * time.Millisecond,
			JobsPerMessage: 32, BatchBudgetUs: 120_000_000, MaxJobBytes: 16 << 20},
		slog.New(slog.NewTextHandler(os.Stderr, nil)))
	if err != nil {
		t.Fatalf("NewWorker: %v", err)
	}
	if _, err := w.Sweep(ctx); err != nil {
		t.Fatalf("Sweep under a nack must return nil (backpressure), got %v", err)
	}

	var pending int
	if err := pool.QueryRow(ctx,
		`SELECT count(*) FROM bn.pending_schedule WHERE key_id=$1 AND source=$2`, keyID, source).Scan(&pending); err != nil {
		t.Fatalf("count pending: %v", err)
	}
	if pending != 1 {
		t.Fatalf("pending rows = %d, want 1 (nacked axis NOT finalized)", pending)
	}
	var last int64
	if err := pool.QueryRow(ctx,
		`SELECT last_scheduled_signature_count FROM bn.keys WHERE pubkey=$1 AND source=$2`,
		pubkey, source).Scan(&last); err != nil {
		t.Fatalf("read cursor: %v", err)
	}
	if last != 0 {
		t.Fatalf("watermark = %d, want 0 (cursor NOT advanced under backpressure)", last)
	}
}

func seedDispatchableAxis(t *testing.T, ctx context.Context, s *pgstore.Store, source, pubkey string, n int) int64 {
	t.Helper()
	return seedDispatchableAxisMode(t, ctx, s, source, pubkey, n, window.Slide)
}

func seedDispatchableAxisMode(t *testing.T, ctx context.Context, s *pgstore.Store, source, pubkey string, n int, mode window.Mode) int64 {
	t.Helper()
	if _, err := s.RegisterSource(ctx, source, false, "backpressure test"); err != nil {
		t.Fatalf("register source: %v", err)
	}
	if _, err := pool.Exec(ctx, `
		INSERT INTO bn.attack_params
		  (curve, algo, bias_type, bias_position, bias_size, signature_count, reduction, eliminate_alpha, normalized)
		VALUES (1,1,1,1,128,4,'flatter',true,false) ON CONFLICT DO NOTHING`); err != nil {
		t.Fatalf("seed attack param: %v", err)
	}
	if err := s.SetTargetingBatch(ctx, []string{source}, []string{"zero"}, []string{"prefix"},
		true, "", pgstore.WindowPlan{Mode: mode}); err != nil {
		t.Fatalf("enable targeting: %v", err)
	}
	if err := s.RefreshTargeting(ctx); err != nil {
		t.Fatalf("refresh targeting: %v", err)
	}
	keyID, err := s.GetOrCreateKeyID(ctx, []byte(pubkey), v1.Curve_CURVE_SECP256K1, v1.Algo_ALGO_ECDSA)
	if err != nil {
		t.Fatalf("GetOrCreateKeyID: %v", err)
	}
	for i, sig := range testsig.ECDSA(t, n) {
		if _, err := pool.Exec(ctx,
			`INSERT INTO bn.signatures (key_id, r, s, msg_hash, source, ingest_seq) VALUES ($1,$2,$3,$4,$5,$6)`,
			keyID, sig.R, sig.S, sig.MsgHash, source, int64((i+1)*10)); err != nil {
			t.Fatalf("seed sig %d: %v", i, err)
		}
	}
	if _, err := pool.Exec(ctx,
		`INSERT INTO bn.keys (pubkey, source, curve, algo, signature_count, last_scheduled_signature_count, status)
		 VALUES ($1,$2,1,1,$3,0,1)`, []byte(pubkey), source, n); err != nil {
		t.Fatalf("seed key: %v", err)
	}
	if _, err := pool.Exec(ctx,
		`INSERT INTO bn.pending_schedule (key_id, source) VALUES ($1,$2)`, keyID, source); err != nil {
		t.Fatalf("seed pending: %v", err)
	}
	return keyID
}

func pendingCount(t *testing.T, ctx context.Context, keyID int64, source string) int {
	t.Helper()
	var n int
	if err := pool.QueryRow(ctx,
		`SELECT count(*) FROM bn.pending_schedule WHERE key_id=$1 AND source=$2`, keyID, source).Scan(&n); err != nil {
		t.Fatalf("count pending: %v", err)
	}
	return n
}

func TestDispatchWorkerRecordsPublishedBytesByWindowMode(t *testing.T) {
	ctx := context.Background()
	s := pgstore.New(pool)

	if _, err := pool.Exec(ctx, "TRUNCATE bn.pending_schedule"); err != nil {
		t.Fatalf("truncate pending_schedule: %v", err)
	}
	const slideSource = "dsptest-bytes-slide"
	const noneSource = "dsptest-bytes-none"
	seedDispatchableAxisMode(t, ctx, s, slideSource, "pk-bytes-slide", 7, window.Slide)
	seedDispatchableAxisMode(t, ctx, s, noneSource, "pk-bytes-none", 7, window.None)

	var mu sync.Mutex
	var bodies [][]byte
	pub := func(_ context.Context, bs [][]byte) error {
		mu.Lock()
		bodies = append(bodies, bs...)
		mu.Unlock()
		return nil
	}
	m := newRecordingMetrics()
	w, err := dispatch.NewWorker(s, []dispatch.Publisher{dispatch.PublishOnly(pub)}, noopDoorbell{}, m,
		dispatch.Config{ClaimBatch: 16, BandSize: 128, Lease: 30 * time.Second, MaxRounds: 8, PollInterval: time.Second, MinPollInterval: 100 * time.Millisecond,
			JobsPerMessage: 32, BatchBudgetUs: 120_000_000, MaxJobBytes: 16 << 20},
		slog.New(slog.NewTextHandler(os.Stderr, nil)))
	if err != nil {
		t.Fatalf("NewWorker: %v", err)
	}
	if _, err := w.Sweep(ctx); err != nil {
		t.Fatalf("Sweep: %v", err)
	}

	mu.Lock()
	jobs := unpackJobs(t, bodies)
	mu.Unlock()
	wantBySource := map[string]int{}
	for _, aj := range jobs {
		wantBySource[aj.Source] += proto.Size(aj)
	}
	if wantBySource[slideSource] == 0 || wantBySource[noneSource] == 0 {
		t.Fatalf("expected published jobs for both sources, got sizes %v", wantBySource)
	}

	if got := m.publishedBytesFor(slideSource, "slide"); got != wantBySource[slideSource] {
		t.Fatalf("published bytes (%s, slide) = %d, want %d (Σ proto.Size of that source's jobs)", slideSource, got, wantBySource[slideSource])
	}
	if got := m.publishedBytesFor(noneSource, "none"); got != wantBySource[noneSource] {
		t.Fatalf("published bytes (%s, none) = %d, want %d (a none cell rides the windowed embed but is labelled by its PLAN mode)", noneSource, got, wantBySource[noneSource])
	}
	if got := m.publishedBytesFor(slideSource, "none"); got != 0 {
		t.Fatalf("slide source recorded %d bytes under `none` — the label must follow the plan mode", got)
	}
	if got := m.publishedByteLabels(); got != 2 {
		t.Fatalf("published-byte labels = %d, want exactly 2 (slide + none; a single-cell-per-source axis never bundles into `mixed`)", got)
	}
}

func seedDispatchableMixedAxis(t *testing.T, ctx context.Context, s *pgstore.Store, source, pubkey string, n int) int64 {
	t.Helper()
	if _, err := s.RegisterSource(ctx, source, false, "mixed-mode bundle test"); err != nil {
		t.Fatalf("register source: %v", err)
	}
	if _, err := pool.Exec(ctx, `
		INSERT INTO bn.attack_params
		  (curve, algo, bias_type, bias_position, bias_size, signature_count, reduction, eliminate_alpha, normalized)
		VALUES (1,1,1,1,128,4,'flatter',true,false), (1,1,1,2,128,6,'flatter',true,false)
		ON CONFLICT DO NOTHING`); err != nil {
		t.Fatalf("seed attack params: %v", err)
	}
	if err := s.SetTargetingBatch(ctx, []string{source}, []string{"zero"}, []string{"prefix"},
		true, "", pgstore.WindowPlan{Mode: window.Tile}); err != nil {
		t.Fatalf("enable zero/prefix tile: %v", err)
	}
	if err := s.SetTargetingBatch(ctx, []string{source}, []string{"zero"}, []string{"suffix"},
		true, "", pgstore.WindowPlan{Mode: window.None}); err != nil {
		t.Fatalf("enable zero/suffix none: %v", err)
	}
	if err := s.RefreshTargeting(ctx); err != nil {
		t.Fatalf("refresh targeting: %v", err)
	}
	keyID, err := s.GetOrCreateKeyID(ctx, []byte(pubkey), v1.Curve_CURVE_SECP256K1, v1.Algo_ALGO_ECDSA)
	if err != nil {
		t.Fatalf("GetOrCreateKeyID: %v", err)
	}
	for i, sig := range testsig.ECDSA(t, n) {
		if _, err := pool.Exec(ctx,
			`INSERT INTO bn.signatures (key_id, r, s, msg_hash, source, ingest_seq) VALUES ($1,$2,$3,$4,$5,$6)`,
			keyID, sig.R, sig.S, sig.MsgHash, source, int64((i+1)*10)); err != nil {
			t.Fatalf("seed sig %d: %v", i, err)
		}
	}
	if _, err := pool.Exec(ctx,
		`INSERT INTO bn.keys (pubkey, source, curve, algo, signature_count, last_scheduled_signature_count, status)
		 VALUES ($1,$2,1,1,$3,0,1)`, []byte(pubkey), source, n); err != nil {
		t.Fatalf("seed key: %v", err)
	}
	if _, err := pool.Exec(ctx,
		`INSERT INTO bn.pending_schedule (key_id, source) VALUES ($1,$2)`, keyID, source); err != nil {
		t.Fatalf("seed pending: %v", err)
	}
	return keyID
}

func TestDispatchWorkerBundlesMixedModeCellsIntoOneJob(t *testing.T) {
	ctx := context.Background()
	s := pgstore.New(pool)
	if _, err := pool.Exec(ctx, "TRUNCATE bn.pending_schedule"); err != nil {
		t.Fatalf("truncate pending_schedule: %v", err)
	}
	const source = "dsptest-mixed"
	seedDispatchableMixedAxis(t, ctx, s, source, "pk-mixed", 12)

	var mu sync.Mutex
	var bodies [][]byte
	pub := func(_ context.Context, bs [][]byte) error {
		mu.Lock()
		bodies = append(bodies, bs...)
		mu.Unlock()
		return nil
	}
	m := newRecordingMetrics()
	w, err := dispatch.NewWorker(s, []dispatch.Publisher{dispatch.PublishOnly(pub)}, noopDoorbell{}, m,
		dispatch.Config{ClaimBatch: 16, BandSize: 128, Lease: 30 * time.Second, MaxRounds: 8, PollInterval: time.Second, MinPollInterval: 100 * time.Millisecond,
			JobsPerMessage: 32, BatchBudgetUs: 600_000_000, MaxJobBytes: 16 << 20},
		slog.New(slog.NewTextHandler(os.Stderr, nil)))
	if err != nil {
		t.Fatalf("NewWorker: %v", err)
	}
	if _, err := w.Sweep(ctx); err != nil {
		t.Fatalf("Sweep: %v", err)
	}

	mu.Lock()
	jobs := unpackJobs(t, bodies)
	mu.Unlock()
	var srcJobs []*v1.AttackJob
	for _, aj := range jobs {
		if aj.Source == source {
			srcJobs = append(srcJobs, aj)
		}
	}
	if len(srcJobs) != 1 {
		t.Fatalf("published %d jobs for the mixed axis, want 1 (C→1 shared-pool dedup)", len(srcJobs))
	}
	job := srcJobs[0]
	if len(job.Params) != 2 {
		t.Fatalf("shared-pool job carries %d params, want 2 (zero/prefix + zero/suffix)", len(job.Params))
	}
	if job.Params[0].SignatureCount != 4 || job.Params[0].BiasPosition != 1 {
		t.Fatalf("param 0 = (n=%d, pos=%d), want (4, prefix=1)", job.Params[0].SignatureCount, job.Params[0].BiasPosition)
	}
	if job.Params[1].SignatureCount != 6 || job.Params[1].BiasPosition != 2 {
		t.Fatalf("param 1 = (n=%d, pos=%d), want (6, suffix=2)", job.Params[1].SignatureCount, job.Params[1].BiasPosition)
	}
	for i, p := range job.Params {
		if len(p.WindowOffsets) == 0 {
			t.Fatalf("param %d has an empty window_offsets (the worker no_windows tripwire)", i)
		}
		if len(p.WindowOffsets) != len(p.WindowIngestOffsets) {
			t.Fatalf("param %d offsets not 1:1 (%d vs %d)", i, len(p.WindowOffsets), len(p.WindowIngestOffsets))
		}
	}
	if len(job.Signatures) == 0 {
		t.Fatal("shared-pool job embedded no signatures")
	}
	if got := m.publishedBytesFor(source, "mixed"); got != proto.Size(job) {
		t.Fatalf("published bytes (%s, mixed) = %d, want %d (proto.Size of the one shared-pool job)", source, got, proto.Size(job))
	}
	if got := m.publishedByteLabels(); got != 1 {
		t.Fatalf("published-byte labels = %d, want exactly 1 (only the `mixed` bundle)", got)
	}
}

func TestDispatchWorkerMetersBoundaryOverlapAcrossChunks(t *testing.T) {
	ctx := context.Background()
	s := pgstore.New(pool)
	if _, err := pool.Exec(ctx, "TRUNCATE bn.pending_schedule"); err != nil {
		t.Fatalf("truncate pending_schedule: %v", err)
	}
	origT, origM := pgstore.LiveSlideJobTargetMs(), pgstore.LiveSlideMaxEmbeddedSigs()
	t.Cleanup(func() { pgstore.SetLiveSlideCaps(origT, origM) })
	pgstore.SetLiveSlideCaps(origT, 8)

	const source = "dsptest-overlap"
	seedDispatchableAxisMode(t, ctx, s, source, "pk-overlap", 20, window.Slide)

	m := newRecordingMetrics()
	pub := func(_ context.Context, _ [][]byte) error { return nil }
	w, err := dispatch.NewWorker(s, []dispatch.Publisher{dispatch.PublishOnly(pub)}, noopDoorbell{}, m,
		dispatch.Config{ClaimBatch: 16, BandSize: 128, Lease: 30 * time.Second, MaxRounds: 8, PollInterval: time.Second, MinPollInterval: 100 * time.Millisecond,
			JobsPerMessage: 32, BatchBudgetUs: 600_000_000, MaxJobBytes: 16 << 20},
		slog.New(slog.NewTextHandler(os.Stderr, nil)))
	if err != nil {
		t.Fatalf("NewWorker: %v", err)
	}
	if _, err := w.Sweep(ctx); err != nil {
		t.Fatalf("Sweep: %v", err)
	}
	if got := m.boundaryOverlapFor(source); got <= 0 {
		t.Fatalf("boundary overlap = %d, want > 0 (a multi-chunk (key,source) re-embeds its shared front across boundaries)", got)
	}
}

func TestDispatchWorkerGateBlocksBeforeReadAndMeters(t *testing.T) {
	ctx := context.Background()
	s := pgstore.New(pool)
	const source = "dsptest-gate-full"
	keyID := seedDispatchableAxis(t, ctx, s, source, "pk-gate-full", 7)

	reads := &sigReadCounter{}
	tracedPool := newTracedPool(t, ctx, reads)
	defer tracedPool.Close()
	tracedStore := pgstore.New(tracedPool)
	if err := tracedStore.RefreshTargeting(ctx); err != nil {
		t.Fatalf("refresh targeting (traced store): %v", err)
	}
	reads.reset()

	fp := &fakePublisher{clear: false}
	m := newRecordingMetrics()
	w, err := dispatch.NewWorker(tracedStore, []dispatch.Publisher{fp}, noopDoorbell{}, m,
		dispatch.Config{ClaimBatch: 16, BandSize: 128, Lease: 30 * time.Second, MaxRounds: 8, PollInterval: time.Second, MinPollInterval: 100 * time.Millisecond,
			JobsPerMessage: 32, BatchBudgetUs: 120_000_000, MaxJobBytes: 16 << 20},
		slog.New(slog.NewTextHandler(os.Stderr, nil)))
	if err != nil {
		t.Fatalf("NewWorker: %v", err)
	}
	if _, err := w.Sweep(ctx); err != nil {
		t.Fatalf("Sweep under a full feed must return nil (backpressure), got %v", err)
	}

	if got := reads.count(); got != 0 {
		t.Fatalf("worker issued %d bn.signatures read(s) under a full feed, want 0 "+
			"(the gate must short-circuit BEFORE FetchSeqBands / FetchOutboxJobSignatures)", got)
	}
	if fp.published() != 0 {
		t.Fatalf("published %d bodies, want 0 (a full feed must publish nothing)", fp.published())
	}
	if fp.reserveCount() == 0 {
		t.Fatal("Reserve was never called — the round must gate on capacity before the read")
	}
	if got := pendingCount(t, ctx, keyID, source); got != 1 {
		t.Fatalf("pending rows = %d, want 1 (gated axis NOT finalized)", got)
	}
	if m.count("full") == 0 {
		t.Fatal(`bn_schedule_dispatch_backpressure_total{reason="full"} did not increment on a gated round`)
	}
	if m.count("nack") != 0 {
		t.Fatalf(`reason="nack" = %d, want 0 (nothing was published)`, m.count("nack"))
	}
}

func TestDispatchWorkerMetersNackBackpressure(t *testing.T) {
	ctx := context.Background()
	s := pgstore.New(pool)
	const source = "dsptest-gate-nack"
	keyID := seedDispatchableAxis(t, ctx, s, source, "pk-gate-nack", 7)

	fp := &fakePublisher{clear: true, nack: true}
	m := newRecordingMetrics()
	w, err := dispatch.NewWorker(s, []dispatch.Publisher{fp}, noopDoorbell{}, m,
		dispatch.Config{ClaimBatch: 16, BandSize: 128, Lease: 30 * time.Second, MaxRounds: 8, PollInterval: time.Second, MinPollInterval: 100 * time.Millisecond,
			JobsPerMessage: 32, BatchBudgetUs: 120_000_000, MaxJobBytes: 16 << 20},
		slog.New(slog.NewTextHandler(os.Stderr, nil)))
	if err != nil {
		t.Fatalf("NewWorker: %v", err)
	}
	if _, err := w.Sweep(ctx); err != nil {
		t.Fatalf("Sweep under a publish nack must return nil (backpressure), got %v", err)
	}

	if got := pendingCount(t, ctx, keyID, source); got != 1 {
		t.Fatalf("pending rows = %d, want 1 (nacked axis NOT finalized)", got)
	}
	if m.count("nack") == 0 {
		t.Fatal(`bn_schedule_dispatch_backpressure_total{reason="nack"} did not increment on a publish nack`)
	}
	if m.count("full") != 0 {
		t.Fatalf(`reason="full" = %d, want 0 (the feed had room; the broker nacked)`, m.count("full"))
	}
}

func TestDispatchWorkerNackDoesNotStrandOtherShards(t *testing.T) {
	ctx := context.Background()
	s := pgstore.New(pool)
	const source = "dsptest-nack-perlane"
	keyA := seedDispatchableAxis(t, ctx, s, source, "pk-nack-perlane-A", 7)
	keyB := seedDispatchableAxis(t, ctx, s, source, "pk-nack-perlane-B", 7)

	fp := &fakePublisher{clear: true, nackFirst: 1}
	m := newRecordingMetrics()
	w, err := dispatch.NewWorker(s, []dispatch.Publisher{fp}, noopDoorbell{}, m,
		dispatch.Config{ClaimBatch: 16, BandSize: 128, Lease: 30 * time.Second, MaxRounds: 8, PollInterval: time.Second, MinPollInterval: 100 * time.Millisecond,
			JobsPerMessage: 32, BatchBudgetUs: 120_000_000, MaxJobBytes: 16 << 20},
		slog.New(slog.NewTextHandler(os.Stderr, nil)))
	if err != nil {
		t.Fatalf("NewWorker: %v", err)
	}
	if _, err := w.Sweep(ctx); err != nil {
		t.Fatalf("Sweep: %v", err)
	}

	if got := pendingCount(t, ctx, keyA, source); got != 0 {
		t.Fatalf("axis A pending rows = %d, want 0 (a nack on another shard must not strand it)", got)
	}
	if got := pendingCount(t, ctx, keyB, source); got != 0 {
		t.Fatalf("axis B pending rows = %d, want 0 (a nack on another shard must not strand it)", got)
	}
	if m.count("nack") == 0 {
		t.Fatal("expected at least one nack backpressure event")
	}
}

func TestDispatchWorkerSweepIsolatesFailingShard(t *testing.T) {
	ctx := context.Background()
	s := pgstore.New(pool)
	const source = "dsptest-isolate"
	keyID := seedDispatchableAxis(t, ctx, s, source, "pk-isolate", 7)

	mod := int64(pgstore.PendingScheduleShardModulus)
	poisonKeyID := (keyID+1)%mod + mod*1_000_000_000
	poisonPubkey := []byte("pk-isolate-poison")
	if _, err := pool.Exec(ctx,
		`INSERT INTO bn.pubkeys (key_id, pubkey, curve, algo) OVERRIDING SYSTEM VALUE VALUES ($1,$2,1,1)`,
		poisonKeyID, poisonPubkey); err != nil {
		t.Fatalf("insert poison pubkey: %v", err)
	}
	if _, err := pool.Exec(ctx,
		`INSERT INTO bn.keys (pubkey, source, curve, algo, signature_count, last_scheduled_signature_count, status, dispatched_through_seq)
		 VALUES ($1,$2,1,1,5,3,1,0)`, poisonPubkey, source); err != nil {
		t.Fatalf("seed poison key: %v", err)
	}
	if _, err := pool.Exec(ctx,
		`INSERT INTO bn.pending_schedule (key_id, source) VALUES ($1,$2)`, poisonKeyID, source); err != nil {
		t.Fatalf("seed poison pending: %v", err)
	}

	var mu sync.Mutex
	var bodies [][]byte
	pub := func(_ context.Context, bs [][]byte) error {
		mu.Lock()
		bodies = append(bodies, bs...)
		mu.Unlock()
		return nil
	}
	m := newRecordingMetrics()
	w, err := dispatch.NewWorker(s, []dispatch.Publisher{dispatch.PublishOnly(pub)}, noopDoorbell{}, m,
		dispatch.Config{ClaimBatch: 16, BandSize: 128, Lease: 30 * time.Second, MaxRounds: 8, PollInterval: time.Second, MinPollInterval: 100 * time.Millisecond,
			JobsPerMessage: 32, BatchBudgetUs: 120_000_000, MaxJobBytes: 16 << 20},
		slog.New(slog.NewTextHandler(os.Stderr, nil)))
	if err != nil {
		t.Fatalf("NewWorker: %v", err)
	}
	if _, err := w.Sweep(ctx); err != nil {
		t.Fatalf("a failing shard must not abort the sweep, but Sweep returned: %v", err)
	}

	mu.Lock()
	published := len(bodies)
	mu.Unlock()
	if published == 0 {
		t.Fatal("healthy axis published nothing — the poison shard blocked the sweep")
	}
	if got := pendingCount(t, ctx, keyID, source); got != 0 {
		t.Fatalf("healthy pending rows = %d, want 0 (claim finalized despite the poison shard)", got)
	}
	if m.shardFailedCount() == 0 {
		t.Fatal("bn_schedule_dispatch_shard_failed_total did not increment on the isolated poison shard — the sole coverage-gap signal")
	}
}

func TestDispatchWorkerSkipsPoisonWindowAndDispatchesRest(t *testing.T) {
	ctx := context.Background()
	s := pgstore.New(pool)
	const source = "dsptest-poison-window"

	healthyKey := seedDispatchableAxis(t, ctx, s, source, "pk-healthy", 7)

	poisonPubkey := []byte("pk-poison")
	poisonKey, err := s.GetOrCreateKeyID(ctx, poisonPubkey, v1.Curve_CURVE_SECP256K1, v1.Algo_ALGO_ECDSA)
	if err != nil {
		t.Fatalf("GetOrCreateKeyID poison: %v", err)
	}
	for i, sig := range testsig.ECDSA(t, 6) {
		if _, err := pool.Exec(ctx,
			`INSERT INTO bn.signatures (key_id, r, s, msg_hash, source, ingest_seq) VALUES ($1,$2,$3,$4,$5,$6)`,
			poisonKey, sig.R, sig.S, sig.MsgHash, source, int64((i+1)*10)); err != nil {
			t.Fatalf("seed poison sig %d: %v", i, err)
		}
	}
	if _, err := pool.Exec(ctx,
		`INSERT INTO bn.keys (pubkey, source, curve, algo, signature_count, last_scheduled_signature_count, dispatched_through_seq, status)
		 VALUES ($1,$2,1,1,6,3,30,1)`, poisonPubkey, source); err != nil {
		t.Fatalf("seed poison key: %v", err)
	}
	if _, err := pool.Exec(ctx,
		`DELETE FROM bn.signatures WHERE key_id=$1 AND ingest_seq=10`, poisonKey); err != nil {
		t.Fatalf("delete already-dispatched sig (stage the short pool): %v", err)
	}
	if _, err := pool.Exec(ctx,
		`INSERT INTO bn.pending_schedule (key_id, source) VALUES ($1,$2)`, poisonKey, source); err != nil {
		t.Fatalf("seed poison pending: %v", err)
	}

	var mu sync.Mutex
	var bodies [][]byte
	pub := func(_ context.Context, bs [][]byte) error {
		mu.Lock()
		bodies = append(bodies, bs...)
		mu.Unlock()
		return nil
	}
	m := newRecordingMetrics()
	w, err := dispatch.NewWorker(s, []dispatch.Publisher{dispatch.PublishOnly(pub)}, noopDoorbell{}, m,
		dispatch.Config{ClaimBatch: 16, BandSize: 128, Lease: 30 * time.Second, MaxRounds: 8, PollInterval: time.Second, MinPollInterval: 100 * time.Millisecond,
			JobsPerMessage: 32, BatchBudgetUs: 120_000_000, MaxJobBytes: 16 << 20},
		slog.New(slog.NewTextHandler(os.Stderr, nil)))
	if err != nil {
		t.Fatalf("NewWorker: %v", err)
	}
	if _, err := w.Sweep(ctx); err != nil {
		t.Fatalf("a poison window must not abort the sweep, but Sweep returned: %v", err)
	}

	mu.Lock()
	jobs := unpackJobs(t, bodies)
	mu.Unlock()
	if len(jobs) == 0 {
		t.Fatal("published nothing — the poison window starved the batch")
	}
	var poisonKeyWindows int
	for _, aj := range jobs {
		if string(aj.Pubkey) == "pk-poison" {
			if len(aj.Params) != 1 || len(aj.Params[0].WindowOffsets) == 0 {
				t.Fatal("poison key's published job has no window plan")
			}
			poisonKeyWindows += len(aj.Params[0].WindowOffsets)
		}
	}
	if poisonKeyWindows == 0 {
		t.Fatal("the poison key's BUILDABLE windows (seqs 50, 60) were dropped — coverage loss; only the stale window (40) must be skipped")
	}
	if got := m.poisonWindowTotal(); got != 1 {
		t.Fatalf("poison_window count = %d, want 1 (only the window ending at seq 40 is un-buildable; the buildable siblings must NOT be counted)", got)
	}
	if got := m.shardFailedCount(); got != 0 {
		t.Fatalf("shard_failed = %d, want 0 — a stale window must be dropped per-window, not isolate the whole shard", got)
	}
	if got := pendingCount(t, ctx, poisonKey, source); got != 0 {
		t.Fatalf("poison pending rows = %d, want 0 (cursor advanced past the stale window, self-clearing)", got)
	}
	if got := pendingCount(t, ctx, healthyKey, source); got != 0 {
		t.Fatalf("healthy pending rows = %d, want 0 (finalized alongside the dropped stale window)", got)
	}
}

type budgetPublisher struct {
	mu     sync.Mutex
	budget int
	bodies [][]byte
}

func (p *budgetPublisher) setBudget(n int) { p.mu.Lock(); p.budget = n; p.mu.Unlock() }

func (p *budgetPublisher) Reserve(context.Context) (bool, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.budget > 0 {
		p.budget--
		return true, nil
	}
	return false, nil
}

func (p *budgetPublisher) Publish(_ context.Context, bs [][]byte) (bool, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.bodies = append(p.bodies, bs...)
	return false, nil
}

func (p *budgetPublisher) recorded() [][]byte {
	p.mu.Lock()
	defer p.mu.Unlock()
	return append([][]byte(nil), p.bodies...)
}

func seedFeasibleAxis(t *testing.T, ctx context.Context, source string, keyID int64, pubkey []byte, nsigs int) {
	t.Helper()
	if _, err := pool.Exec(ctx,
		`INSERT INTO bn.pubkeys (key_id, pubkey, curve, algo) OVERRIDING SYSTEM VALUE VALUES ($1,$2,1,1)`,
		keyID, pubkey); err != nil {
		t.Fatalf("seed pubkey %d: %v", keyID, err)
	}
	if _, err := pool.Exec(ctx,
		`INSERT INTO bn.keys (pubkey, source, curve, algo, signature_count, last_scheduled_signature_count, status)
		 VALUES ($1,$2,1,1,$3,0,1)`, pubkey, source, nsigs); err != nil {
		t.Fatalf("seed key %d: %v", keyID, err)
	}
	for i, sig := range testsig.ECDSA(t, nsigs) {
		if _, err := pool.Exec(ctx,
			`INSERT INTO bn.signatures (key_id, r, s, msg_hash, source, ingest_seq) VALUES ($1,$2,$3,$4,$5,$6)`,
			keyID, sig.R, sig.S, sig.MsgHash, source, int64((i+1)*10)); err != nil {
			t.Fatalf("seed sig %d for key %d: %v", i, keyID, err)
		}
	}
	if _, err := pool.Exec(ctx,
		`INSERT INTO bn.pending_schedule (key_id, source) VALUES ($1,$2)`, keyID, source); err != nil {
		t.Fatalf("seed pending %d: %v", keyID, err)
	}
}

func TestSweepResumesShardCursorAcrossBackpressuredSweeps(t *testing.T) {
	ctx := context.Background()
	s := pgstore.New(pool)
	const source = "shardfair"

	if _, err := pool.Exec(ctx, `DELETE FROM bn.pending_schedule`); err != nil {
		t.Fatalf("clear pending_schedule: %v", err)
	}
	if _, err := s.RegisterSource(ctx, source, false, "shard fairness test"); err != nil {
		t.Fatalf("register source: %v", err)
	}
	if _, err := pool.Exec(ctx, `
		INSERT INTO bn.attack_params
		  (curve, algo, bias_type, bias_position, bias_size, signature_count, reduction, eliminate_alpha, normalized)
		VALUES (1,1,1,1,128,4,'flatter',true,false) ON CONFLICT DO NOTHING`); err != nil {
		t.Fatalf("seed attack param: %v", err)
	}
	if err := s.SetTargetingBatch(ctx, []string{source}, []string{"zero"}, []string{"prefix"},
		true, "", pgstore.WindowPlan{Mode: window.Slide}); err != nil {
		t.Fatalf("enable targeting: %v", err)
	}
	if err := s.RefreshTargeting(ctx); err != nil {
		t.Fatalf("refresh targeting: %v", err)
	}

	const lowKeyID = 64000
	const highKeyID = 64063
	highPubkey := []byte("pk-highshard-63")
	seedFeasibleAxis(t, ctx, source, lowKeyID, []byte("pk-lowshard-0"), 40)
	seedFeasibleAxis(t, ctx, source, highKeyID, highPubkey, 4)

	pub := &budgetPublisher{}
	w, err := dispatch.NewWorker(s, []dispatch.Publisher{pub}, noopDoorbell{}, noopMetrics{},
		dispatch.Config{ClaimBatch: 16, BandSize: 4, Lease: 30 * time.Second, MaxRounds: 8,
			PollInterval: time.Second, MinPollInterval: 100 * time.Millisecond,
			JobsPerMessage: 32, BatchBudgetUs: 120_000_000, MaxJobBytes: 16 << 20},
		slog.New(slog.NewTextHandler(os.Stderr, nil)))
	if err != nil {
		t.Fatalf("NewWorker: %v", err)
	}

	for i := 0; i < 5; i++ {
		pub.setBudget(1)
		if _, err := w.Sweep(ctx); err != nil {
			t.Fatalf("sweep %d: %v", i, err)
		}
	}

	for _, aj := range unpackJobs(t, pub.recorded()) {
		if bytes.Equal(aj.Pubkey, highPubkey) {
			return
		}
	}
	t.Fatal("shard 63 (high key_id) was never dispatched across 5 backpressured sweeps: the sweep " +
		"restarts its shard cursor at 0 each sweep and starves the high-numbered shards")
}
