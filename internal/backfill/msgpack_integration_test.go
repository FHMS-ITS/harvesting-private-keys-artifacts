package backfill_test

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"log/slog"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/vmihailenco/msgpack/v5"
	"google.golang.org/grpc"
	"google.golang.org/protobuf/proto"

	"bn/internal/amqp"
	"bn/internal/backfill"
	"bn/internal/backpressure"
	"bn/internal/cache"
	"bn/internal/curve"
	"bn/internal/dbtest"
	"bn/internal/dispatch"
	"bn/internal/ingest/server"
	"bn/internal/ingest/worker"
	pgmig "bn/internal/migrations/pg"
	"bn/internal/pgstore"
	"bn/internal/registry"
	v1 "bn/schemas/gen/go/biased_nonces/v1"
)

var (
	amqpURL string
	pool    *pgxpool.Pool
)

var testRegistry *registry.Registry

func newTestStore() *pgstore.Store {
	s := pgstore.New(pool)
	s.UseNonceRegistry(testRegistry)
	return s
}

func TestMain(m *testing.M) {
	ctx := context.Background()
	pgu, pgTerm, err := dbtest.StartPostgres(ctx)
	if err != nil {
		fmt.Fprintln(os.Stderr, "postgres:", err)
		os.Exit(1)
	}
	defer pgTerm(ctx)
	aq, aqTerm, err := dbtest.StartRabbitMQ(ctx)
	if err != nil {
		fmt.Fprintln(os.Stderr, "rabbitmq:", err)
		os.Exit(1)
	}
	defer aqTerm(ctx)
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
	amqpURL, pool = aq, p

	regDir, err := os.MkdirTemp("", "bn-registry-backfill-test")
	if err != nil {
		fmt.Fprintln(os.Stderr, "registry tempdir:", err)
		os.Exit(1)
	}
	reg, err := registry.Open(regDir)
	if err != nil {
		fmt.Fprintln(os.Stderr, "open test registry:", err)
		os.Exit(1)
	}
	testRegistry = reg

	os.Exit(m.Run())
}

func testScalar(seed uint64) *big.Int {
	h := sha256.Sum256(binary.BigEndian.AppendUint64(nil, seed))
	x := new(big.Int).SetBytes(h[:])
	n := curve.Secp256k1.Order()
	x.Mod(x, new(big.Int).Sub(n, big.NewInt(1)))
	x.Add(x, big.NewInt(1))
	return x
}

func signECDSA(d, k, m *big.Int) (r, s *big.Int) {
	c := curve.Secp256k1
	n := c.Order()
	r = new(big.Int).Mod(c.ScalarMulGenerator(k).X, n)
	kInv := new(big.Int).ModInverse(k, n)
	s = new(big.Int).Mod(new(big.Int).Mul(kInv, new(big.Int).Add(m, new(big.Int).Mul(r, d))), n)
	return r, s
}

const ingestSource = "src"

func resetIngest(t *testing.T) {
	t.Helper()
	ctx := context.Background()
	for _, tbl := range []string{"bn.pending_schedule", "bn.keys", "bn.signatures", "bn.pubkeys", "bn.attack_params", "bn.sources"} {
		if _, err := pool.Exec(ctx, "TRUNCATE "+tbl+" CASCADE"); err != nil {
			t.Fatalf("reset %s: %v", tbl, err)
		}
	}
	if _, err := pool.Exec(ctx,
		"INSERT INTO bn.sources (source, normalized) VALUES ($1, false)", ingestSource); err != nil {
		t.Fatalf("register source: %v", err)
	}
	if err := testRegistry.DeleteAll(); err != nil {
		t.Fatalf("reset nonce registry: %v", err)
	}
}

func seedParam(t *testing.T, sigCount int) {
	t.Helper()
	if _, err := pool.Exec(context.Background(), `
		INSERT INTO bn.attack_params
		  (curve, algo, bias_type, bias_position, bias_size, signature_count,
		   reduction, reduction_params, eliminate_alpha, normalized)
		VALUES (1, 1, 1, 1, 128, $1, 'flatter', '{}', true, false)`,
		sigCount); err != nil {
		t.Fatalf("seedParam: %v", err)
	}
}

type pipeline struct {
	apiAddr string
}

func startPipeline(t *testing.T) *pipeline {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)

	queue := "sig.ingest.test." + strings.ReplaceAll(t.Name(), "/", ".")

	pg := newTestStore()

	pubConn, err := amqp.Dial(amqpURL)
	if err != nil {
		t.Fatalf("dial api publisher: %v", err)
	}
	t.Cleanup(func() { _ = pubConn.Close() })
	if err := pubConn.DeclareQueue(queue); err != nil {
		t.Fatalf("declare queue: %v", err)
	}
	apiSources := cache.NewSources(pg.LoadSources)
	if err := apiSources.Refresh(ctx); err != nil {
		t.Fatalf("api sources refresh: %v", err)
	}

	lis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	gs := grpc.NewServer()
	v1.RegisterIngestServiceServer(gs, server.New(pubConn, queue, 1, apiSources, nil))
	go func() { _ = gs.Serve(lis) }()
	t.Cleanup(gs.Stop)

	consConn, err := amqp.Dial(amqpURL)
	if err != nil {
		t.Fatalf("dial worker consumer: %v", err)
	}
	t.Cleanup(func() { _ = consConn.Close() })
	if err := consConn.DeclareQueue(queue); err != nil {
		t.Fatalf("declare queue (worker): %v", err)
	}
	deliveries, err := consConn.Consume(queue)
	if err != nil {
		t.Fatalf("consume: %v", err)
	}
	workerSources := cache.NewSources(pg.LoadSources)
	if err := workerSources.Refresh(ctx); err != nil {
		t.Fatalf("worker sources refresh: %v", err)
	}
	if _, err := pool.Exec(ctx, `
		INSERT INTO bn.attack_targeting (source, bias_type, position, enabled, window_mode)
		VALUES ($1, 'zero', 'prefix', true, 'slide')
		ON CONFLICT (source, bias_type, position) DO UPDATE SET enabled = true, window_mode = 'slide'`,
		ingestSource); err != nil {
		t.Fatalf("enable targeting: %v", err)
	}
	if err := pg.RefreshTargeting(ctx); err != nil {
		t.Fatalf("refresh targeting: %v", err)
	}
	w := worker.New(pg, workerSources, slog.New(slog.NewTextHandler(os.Stderr, nil)), nil)
	go func() { _ = w.Run(ctx, worker.Adapt(ctx, deliveries), 4, nil) }()

	return &pipeline{apiAddr: lis.Addr().String()}
}

func validECDSARecord(privSeed int64, rSeeds ...int64) backfill.MsgpackRecord {
	c := curve.Secp256k1
	d := testScalar(uint64(privSeed) * 100)
	q := c.SEC1Compress(c.ScalarMulGenerator(d))
	sigs := make([]backfill.MsgpackRecordSig, len(rSeeds))
	for i, rs := range rSeeds {
		k := testScalar(uint64(rs) * 200)
		h := testScalar(uint64(privSeed)*1000 + uint64(rs))
		r, s := signECDSA(d, k, h)
		fw := c.FieldBytes()
		rB, sB, hB := make([]byte, fw), make([]byte, fw), make([]byte, fw)
		r.FillBytes(rB)
		s.FillBytes(sB)
		h.FillBytes(hB)
		sigs[i] = backfill.MsgpackRecordSig{H: hB, R: rB, S: sB}
	}
	return backfill.MsgpackRecord{Q: q, Sig: sigs}
}

func badWidthRecord(privSeed int64) backfill.MsgpackRecord {
	c := curve.Secp256k1
	d := testScalar(uint64(privSeed) * 100)
	fw := c.FieldBytes()
	hB := make([]byte, fw)
	sB := make([]byte, fw)
	testScalar(uint64(privSeed)*100 + 1).FillBytes(hB)
	testScalar(uint64(privSeed)*100 + 2).FillBytes(sB)
	return backfill.MsgpackRecord{
		Q: c.SEC1Compress(c.ScalarMulGenerator(d)),
		Sig: []backfill.MsgpackRecordSig{
			{H: hB, R: []byte{1, 2, 3, 4}, S: sB},
		},
	}
}

func writeMsgpack(t *testing.T, records []backfill.MsgpackRecord) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "corpus.msgpack")
	f, err := os.Create(path)
	if err != nil {
		t.Fatalf("create msgpack file: %v", err)
	}
	defer func() {
		if err := f.Close(); err != nil {
			t.Fatalf("close msgpack file: %v", err)
		}
	}()
	enc := msgpack.NewEncoder(f)
	for i, rec := range records {
		if err := enc.Encode(rec); err != nil {
			t.Fatalf("encode record %d: %v", i, err)
		}
	}
	return path
}

func runBackfill(t *testing.T, p *pipeline, path string) backfill.MsgpackSummary {
	t.Helper()
	summary, err := backfill.MsgpackRun(context.Background(), backfill.MsgpackArgs{
		From:    path,
		Source:  ingestSource,
		Curve:   v1.Curve_CURVE_SECP256K1,
		Algo:    v1.Algo_ALGO_ECDSA,
		APIAddr: p.apiAddr,
		Streams: 1,
	}, slog.New(slog.NewTextHandler(os.Stderr, nil)))
	if err != nil {
		t.Fatalf("MsgpackRun: %v", err)
	}
	return summary
}

func distinctSignatures(t *testing.T, pubkey []byte) int {
	t.Helper()
	var n int64
	if err := pool.QueryRow(context.Background(),
		`SELECT count(*) FROM bn.signatures s JOIN bn.pubkeys p ON p.key_id = s.key_id WHERE p.pubkey = $1`,
		pubkey).Scan(&n); err != nil {
		t.Fatalf("distinctSignatures: %v", err)
	}
	return int(n)
}

func keyCount(t *testing.T, pubkey []byte) int64 {
	t.Helper()
	var n int64
	err := pool.QueryRow(context.Background(),
		"SELECT signature_count FROM bn.keys WHERE pubkey=$1 AND source=$2",
		pubkey, ingestSource).Scan(&n)
	if err != nil {
		return -1
	}
	return n
}

type dispatchNoopDoorbell struct{}

func (dispatchNoopDoorbell) C() <-chan struct{} { return nil }

type dispatchNoopMetrics struct{}

func (dispatchNoopMetrics) ThresholdCrossed(string, int)       {}
func (dispatchNoopMetrics) Backpressured(string)               {}
func (dispatchNoopMetrics) ShardFailed()                       {}
func (dispatchNoopMetrics) PoisonWindow(string, int)           {}
func (dispatchNoopMetrics) OrphanAxis(int)                     {}
func (dispatchNoopMetrics) PublishedBytes(string, string, int) {}
func (dispatchNoopMetrics) BoundaryOverlap(string, int)        {}

func driveDispatch(t *testing.T) []*v1.AttackJob {
	t.Helper()
	ctx := context.Background()
	s := pgstore.New(pool)
	if err := s.RefreshTargeting(ctx); err != nil {
		t.Fatalf("dispatch: refresh targeting: %v", err)
	}
	var mu sync.Mutex
	var bodies [][]byte
	pub := func(_ context.Context, bs [][]byte) error {
		mu.Lock()
		bodies = append(bodies, bs...)
		mu.Unlock()
		return nil
	}
	w, err := dispatch.NewWorker(s, []dispatch.Publisher{dispatch.PublishOnly(pub)}, dispatchNoopDoorbell{}, dispatchNoopMetrics{},
		dispatch.Config{ClaimBatch: 64, BandSize: 1000, Lease: 30 * time.Second, MaxRounds: 64, PollInterval: time.Second, MinPollInterval: 100 * time.Millisecond,
			JobsPerMessage: 32, BatchBudgetUs: 120_000_000, MaxJobBytes: 16 << 20},
		slog.New(slog.NewTextHandler(os.Stderr, nil)))
	if err != nil {
		t.Fatalf("dispatch NewWorker: %v", err)
	}
	if _, err := w.Sweep(ctx); err != nil {
		t.Fatalf("dispatch Sweep: %v", err)
	}
	mu.Lock()
	defer mu.Unlock()
	var jobs []*v1.AttackJob
	for _, b := range bodies {
		var batch v1.AttackJobBatch
		if err := proto.Unmarshal(b, &batch); err != nil {
			t.Fatalf("decode published batch: %v", err)
		}
		jobs = append(jobs, batch.Jobs...)
	}
	return jobs
}

func dispatchedPubkeys(jobs []*v1.AttackJob) map[string]bool {
	out := map[string]bool{}
	for _, j := range jobs {
		out[string(j.Pubkey)] = true
	}
	return out
}

func keyUpdatedAt(t *testing.T, pubkey []byte) time.Time {
	t.Helper()
	var ts time.Time
	if err := pool.QueryRow(context.Background(),
		"SELECT updated_at FROM bn.keys WHERE pubkey=$1 AND source=$2",
		pubkey, ingestSource).Scan(&ts); err != nil {
		t.Fatalf("keyUpdatedAt: %v", err)
	}
	return ts
}

func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(15 * time.Second)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(25 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", what)
}

func TestBackfillIntegration_ValidBundleFlowsEndToEnd(t *testing.T) {
	resetIngest(t)
	p := startPipeline(t)

	pubkey := recordPubkey(1)
	path := writeMsgpack(t, []backfill.MsgpackRecord{validECDSARecord(1, 11)})

	summary := runBackfill(t, p, path)
	if summary.BundlesSubmitted != 1 || summary.BundlesAccepted != 1 || summary.BundlesRejected != 0 {
		t.Fatalf("summary = %d/%d/%d submitted/accepted/rejected, want 1/1/0",
			summary.BundlesSubmitted, summary.BundlesAccepted, summary.BundlesRejected)
	}

	waitFor(t, "key signature_count to reach 1", func() bool { return keyCount(t, pubkey) == 1 })
	if got := distinctSignatures(t, pubkey); got != 1 {
		t.Fatalf("distinct signatures = %d, want 1", got)
	}
}

func TestBackfillIntegration_QueueGateGatesSubmitLoop(t *testing.T) {
	resetIngest(t)
	p := startPipeline(t)

	var probes atomic.Int32
	inspect := func() (int, error) {
		if probes.Add(1) == 1 {
			return 100, nil
		}
		return 0, nil
	}
	gate, err := backpressure.NewQueueGate(inspect, 100, 10, 5*time.Millisecond,
		slog.New(slog.NewTextHandler(os.Stderr, nil)))
	if err != nil {
		t.Fatalf("NewQueueGate: %v", err)
	}

	pubkey := recordPubkey(1)
	path := writeMsgpack(t, []backfill.MsgpackRecord{validECDSARecord(1, 11)})
	summary, err := backfill.MsgpackRun(context.Background(), backfill.MsgpackArgs{
		From:    path,
		Source:  ingestSource,
		Curve:   v1.Curve_CURVE_SECP256K1,
		Algo:    v1.Algo_ALGO_ECDSA,
		APIAddr: p.apiAddr,
		Gate:    gate,
		Streams: 1,
	}, slog.New(slog.NewTextHandler(os.Stderr, nil)))
	if err != nil {
		t.Fatalf("MsgpackRun: %v", err)
	}
	if summary.BundlesAccepted != 1 {
		t.Fatalf("accepted = %d, want 1", summary.BundlesAccepted)
	}
	if got := probes.Load(); got < 2 {
		t.Fatalf("gate probed %d times, want >= 2 (flood + drained re-probe)", got)
	}
	waitFor(t, "key signature_count to reach 1", func() bool { return keyCount(t, pubkey) == 1 })
}

func recordPubkey(privSeed int64) []byte {
	c := curve.Secp256k1
	return c.SEC1Compress(c.ScalarMulGenerator(testScalar(uint64(privSeed) * 100)))
}

func threeRecordCorpus(t *testing.T) string {
	t.Helper()
	return writeMsgpack(t, []backfill.MsgpackRecord{
		validECDSARecord(1, 11),
		validECDSARecord(2, 21, 22),
		badWidthRecord(3),
	})
}

func TestBackfillIntegration_RejectCountedAndStateLands(t *testing.T) {
	resetIngest(t)
	seedParam(t, 2)
	p := startPipeline(t)

	p1, p2, pBad := recordPubkey(1), recordPubkey(2), recordPubkey(3)
	summary := runBackfill(t, p, threeRecordCorpus(t))

	if summary.BundlesSubmitted != 3 || summary.BundlesAccepted != 2 || summary.BundlesRejected != 1 {
		t.Fatalf("summary = %d/%d/%d submitted/accepted/rejected, want 3/2/1",
			summary.BundlesSubmitted, summary.BundlesAccepted, summary.BundlesRejected)
	}
	if !containsSubstr(summary.SampleRejects, "must each be 32 bytes") {
		t.Fatalf("SampleRejects = %v, want one mentioning the 32-byte width reject", summary.SampleRejects)
	}

	waitFor(t, "both keys to reach their counts",
		func() bool { return keyCount(t, p1) == 1 && keyCount(t, p2) == 2 })

	if got := distinctSignatures(t, p1); got != 1 {
		t.Fatalf("P1 distinct signatures = %d, want 1", got)
	}
	if got := distinctSignatures(t, p2); got != 2 {
		t.Fatalf("P2 distinct signatures = %d, want 2", got)
	}

	if got := distinctSignatures(t, pBad); got != 0 {
		t.Fatalf("rejected bundle landed %d signatures in bn.signatures, want 0", got)
	}
	if got := keyCount(t, pBad); got != -1 {
		t.Fatalf("rejected bundle created a bn.keys row (count=%d), want none", got)
	}

	if pks := dispatchedPubkeys(driveDispatch(t)); len(pks) != 1 || !pks[string(p2)] {
		t.Fatalf("dispatch scheduled %d keys, want exactly P2 (the crossing key)", len(pks))
	}
}

func TestBackfillIntegration_MultiStreamLandsSameState(t *testing.T) {
	resetIngest(t)
	seedParam(t, 2)
	p := startPipeline(t)

	p1, p2, pBad := recordPubkey(1), recordPubkey(2), recordPubkey(3)
	summary, err := backfill.MsgpackRun(context.Background(), backfill.MsgpackArgs{
		From:    threeRecordCorpus(t),
		Source:  ingestSource,
		Curve:   v1.Curve_CURVE_SECP256K1,
		Algo:    v1.Algo_ALGO_ECDSA,
		APIAddr: p.apiAddr,
		Streams: 4,
	}, slog.New(slog.NewTextHandler(os.Stderr, nil)))
	if err != nil {
		t.Fatalf("MsgpackRun: %v", err)
	}
	if summary.BundlesSubmitted != 3 || summary.BundlesAccepted != 2 || summary.BundlesRejected != 1 {
		t.Fatalf("summary = %d/%d/%d submitted/accepted/rejected, want 3/2/1",
			summary.BundlesSubmitted, summary.BundlesAccepted, summary.BundlesRejected)
	}
	if !containsSubstr(summary.SampleRejects, "must each be 32 bytes") {
		t.Fatalf("SampleRejects = %v, want one mentioning the 32-byte width reject", summary.SampleRejects)
	}

	waitFor(t, "both keys to reach their counts",
		func() bool { return keyCount(t, p1) == 1 && keyCount(t, p2) == 2 })
	if got := distinctSignatures(t, p1); got != 1 {
		t.Fatalf("P1 distinct signatures = %d, want 1", got)
	}
	if got := distinctSignatures(t, p2); got != 2 {
		t.Fatalf("P2 distinct signatures = %d, want 2", got)
	}
	if got := distinctSignatures(t, pBad); got != 0 {
		t.Fatalf("rejected bundle landed %d signatures, want 0", got)
	}
	if pks := dispatchedPubkeys(driveDispatch(t)); len(pks) != 1 || !pks[string(p2)] {
		t.Fatalf("dispatch scheduled %d keys, want exactly P2 (the crossing key)", len(pks))
	}
}

func containsSubstr(ss []string, sub string) bool {
	for _, s := range ss {
		if strings.Contains(s, sub) {
			return true
		}
	}
	return false
}

func TestBackfillIntegration_SecondRunIdempotent(t *testing.T) {
	resetIngest(t)
	seedParam(t, 2)
	p := startPipeline(t)

	p1, p2 := recordPubkey(1), recordPubkey(2)
	path := threeRecordCorpus(t)

	if s := runBackfill(t, p, path); s.BundlesAccepted != 2 {
		t.Fatalf("first run accepted = %d, want 2", s.BundlesAccepted)
	}
	waitFor(t, "first-run state",
		func() bool { return keyCount(t, p1) == 1 && keyCount(t, p2) == 2 })
	firstJobs := driveDispatch(t)
	if pks := dispatchedPubkeys(firstJobs); len(pks) != 1 || !pks[string(p2)] {
		t.Fatalf("first run scheduled %d keys, want exactly P2", len(pks))
	}
	firstRunJobs := len(firstJobs)
	before1, before2 := keyUpdatedAt(t, p1), keyUpdatedAt(t, p2)

	summary := runBackfill(t, p, path)
	if summary.BundlesSubmitted != 3 || summary.BundlesAccepted != 2 || summary.BundlesRejected != 1 {
		t.Fatalf("second run summary = %d/%d/%d, want 3/2/1",
			summary.BundlesSubmitted, summary.BundlesAccepted, summary.BundlesRejected)
	}
	waitFor(t, "second-run re-process", func() bool {
		return keyUpdatedAt(t, p1).After(before1) && keyUpdatedAt(t, p2).After(before2)
	})

	if got := distinctSignatures(t, p1); got != 1 {
		t.Fatalf("after re-run P1 distinct signatures = %d, want 1 (no duplicate counted)", got)
	}
	if got := distinctSignatures(t, p2); got != 2 {
		t.Fatalf("after re-run P2 distinct signatures = %d, want 2 (no duplicate counted)", got)
	}
	if c1, c2 := keyCount(t, p1), keyCount(t, p2); c1 != 1 || c2 != 2 {
		t.Fatalf("after re-run key counts = %d/%d, want 1/2", c1, c2)
	}
	if got := len(driveDispatch(t)); got != 0 {
		t.Fatalf("after re-run published %d jobs, want 0 (no new scheduling; first run published %d)", got, firstRunJobs)
	}
}

func TestBackfillIntegration_SkipFastForwardsPrefix(t *testing.T) {
	resetIngest(t)
	p := startPipeline(t)

	p1, p2, p3 := recordPubkey(1), recordPubkey(2), recordPubkey(3)
	path := writeMsgpack(t, []backfill.MsgpackRecord{
		validECDSARecord(1, 11),
		validECDSARecord(2, 21),
		validECDSARecord(3, 31),
	})

	summary, err := backfill.MsgpackRun(context.Background(), backfill.MsgpackArgs{
		From:    path,
		Source:  ingestSource,
		Curve:   v1.Curve_CURVE_SECP256K1,
		Algo:    v1.Algo_ALGO_ECDSA,
		APIAddr: p.apiAddr,
		Skip:    2,
		Streams: 1,
	}, slog.New(slog.NewTextHandler(os.Stderr, nil)))
	if err != nil {
		t.Fatalf("MsgpackRun (skip 2): %v", err)
	}
	if summary.BundlesSubmitted != 1 || summary.BundlesAccepted != 1 || summary.BundlesRejected != 0 {
		t.Fatalf("skip-2 summary = %d/%d/%d submitted/accepted/rejected, want 1/1/0",
			summary.BundlesSubmitted, summary.BundlesAccepted, summary.BundlesRejected)
	}

	waitFor(t, "P3 (the unskipped record) to land", func() bool { return keyCount(t, p3) == 1 })
	if got := distinctSignatures(t, p3); got != 1 {
		t.Fatalf("P3 distinct signatures = %d, want 1", got)
	}
	if c1, c2 := keyCount(t, p1), keyCount(t, p2); c1 != -1 || c2 != -1 {
		t.Fatalf("skipped records created bn.keys rows (counts %d/%d), want -1/-1 (none)", c1, c2)
	}
	if s1, s2 := distinctSignatures(t, p1), distinctSignatures(t, p2); s1 != 0 || s2 != 0 {
		t.Fatalf("skipped records landed signatures (%d/%d), want 0/0", s1, s2)
	}

	noop, err := backfill.MsgpackRun(context.Background(), backfill.MsgpackArgs{
		From:    path,
		Source:  ingestSource,
		Curve:   v1.Curve_CURVE_SECP256K1,
		Algo:    v1.Algo_ALGO_ECDSA,
		APIAddr: p.apiAddr,
		Skip:    5,
		Streams: 1,
	}, slog.New(slog.NewTextHandler(os.Stderr, nil)))
	if err != nil {
		t.Fatalf("MsgpackRun (skip past end): %v", err)
	}
	if noop.BundlesSubmitted != 0 || noop.BundlesAccepted != 0 || noop.BundlesRejected != 0 {
		t.Fatalf("skip-past-end summary = %d/%d/%d, want 0/0/0",
			noop.BundlesSubmitted, noop.BundlesAccepted, noop.BundlesRejected)
	}
}
