package handler_test

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/binary"
	"fmt"
	"log/slog"
	"math/big"
	"os"
	"testing"
	"time"

	_ "github.com/ClickHouse/clickhouse-go/v2"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
	"google.golang.org/protobuf/proto"

	"bn/internal/amqp"
	"bn/internal/chstore"
	"bn/internal/curve"
	"bn/internal/dbtest"
	chmig "bn/internal/migrations/ch"
	pgmig "bn/internal/migrations/pg"
	"bn/internal/pgstore"
	"bn/internal/result/handler"
	v1 "bn/schemas/gen/go/biased_nonces/v1"
)

func testScalarBytes(seed uint64) []byte {
	h := sha256.Sum256(binary.BigEndian.AppendUint64(nil, seed))
	x := new(big.Int).SetBytes(h[:])
	n, _ := new(big.Int).SetString("FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141", 16)
	x.Mod(x, new(big.Int).Sub(n, big.NewInt(1)))
	x.Add(x, big.NewInt(1))
	out := make([]byte, 32)
	x.FillBytes(out)
	return out
}

func testPubkeyBytes(seed uint64) []byte {
	d := new(big.Int).SetBytes(testScalarBytes(seed))
	return curve.Secp256k1.SEC1Compress(curve.Secp256k1.ScalarMulGenerator(d))
}

func withAttemptKey(a *v1.AttemptResult) *v1.AttemptResult {
	a.BiasType = v1.BiasType_BIAS_TYPE_ZERO
	a.BiasPosition = 1
	a.BiasSize = 4
	a.SignatureCount = 100
	a.Normalized = false
	a.WindowsTried = 1
	return a
}

func newJobID() []byte {
	u := uuid.New()
	return u[:]
}

var (
	amqpURL string
	pool    *pgxpool.Pool
	chStore *chstore.Store
	chDB    *sql.DB
)

func TestMain(m *testing.M) {
	ctx := context.Background()
	pgu, pgTerm, err := dbtest.StartPostgres(ctx)
	if err != nil {
		fmt.Fprintln(os.Stderr, "postgres:", err)
		os.Exit(1)
	}
	defer pgTerm(ctx)
	mqu, mqTerm, err := dbtest.StartRabbitMQ(ctx)
	if err != nil {
		fmt.Fprintln(os.Stderr, "rabbitmq:", err)
		os.Exit(1)
	}
	defer mqTerm(ctx)
	chu, chTerm, err := dbtest.StartClickHouse(ctx)
	if err != nil {
		fmt.Fprintln(os.Stderr, "clickhouse:", err)
		os.Exit(1)
	}
	defer chTerm(ctx)
	if err := pgmig.Up(ctx, pgu); err != nil {
		fmt.Fprintln(os.Stderr, "migrate:", err)
		os.Exit(1)
	}
	if err := chmig.Up(ctx, chu); err != nil {
		fmt.Fprintln(os.Stderr, "migrate-ch:", err)
		os.Exit(1)
	}
	p, err := pgxpool.New(ctx, pgu)
	if err != nil {
		fmt.Fprintln(os.Stderr, "pool:", err)
		os.Exit(1)
	}
	defer p.Close()
	chs, err := chstore.Open(chu)
	if err != nil {
		fmt.Fprintln(os.Stderr, "chstore:", err)
		os.Exit(1)
	}
	defer chs.Close()
	cdb, err := sql.Open("clickhouse", chu)
	if err != nil {
		fmt.Fprintln(os.Stderr, "ch sql:", err)
		os.Exit(1)
	}
	defer cdb.Close()
	amqpURL = mqu
	pool = p
	chStore = chs
	chDB = cdb
	os.Exit(m.Run())
}

const (
	testBatchSize    = 16
	testBatchTimeout = 50 * time.Millisecond
)

func newHandler(t *testing.T) *handler.Handler {
	t.Helper()
	ctx := context.Background()
	for _, tbl := range []string{"bn.key_break_class", "bn.keys"} {
		if _, err := pool.Exec(ctx, "DELETE FROM "+tbl); err != nil {
			t.Fatalf("reset %s: %v", tbl, err)
		}
	}
	if _, err := chDB.ExecContext(ctx, "TRUNCATE TABLE bn.attempts_ledger"); err != nil {
		t.Fatalf("reset ledger: %v", err)
	}
	return handler.New(pgstore.New(pool), chStore, slog.New(slog.NewTextHandler(os.Stderr, nil)), nil, testBatchSize, testBatchTimeout)
}

func chAttemptCount(t *testing.T, pubkey []byte) int {
	t.Helper()
	var n uint64
	if err := chDB.QueryRow(
		"SELECT count(DISTINCT (pubkey, source, bias_type, bias_position, bias_size, signature_count, normalized)) "+
			"FROM bn.attempts_ledger WHERE pubkey = ?", string(pubkey)).Scan(&n); err != nil {
		t.Fatalf("chAttemptCount: %v", err)
	}
	return int(n)
}

func keyBreakClassCount(t *testing.T, pubkey []byte) int {
	t.Helper()
	var n int
	if err := pool.QueryRow(context.Background(),
		"SELECT count(*) FROM bn.key_break_class WHERE pubkey = $1", pubkey).Scan(&n); err != nil {
		t.Fatalf("keyBreakClassCount: %v", err)
	}
	return n
}

func keyState(t *testing.T, pubkey []byte) (status int16, recovered []byte) {
	t.Helper()
	if err := pool.QueryRow(context.Background(),
		"SELECT status, recovered_private_key FROM bn.keys WHERE pubkey = $1", pubkey).
		Scan(&status, &recovered); err != nil {
		t.Fatalf("keyState: %v", err)
	}
	return
}

func seedActiveKey(t *testing.T, pubkey []byte) {
	t.Helper()
	if _, err := pool.Exec(context.Background(),
		`INSERT INTO bn.pubkeys (pubkey, curve, algo) VALUES ($1,1,1)
		 ON CONFLICT (pubkey) DO NOTHING`, pubkey); err != nil {
		t.Fatalf("seed pubkey: %v", err)
	}
	if _, err := pool.Exec(context.Background(),
		`INSERT INTO bn.keys (pubkey, source, curve, algo, signature_count, last_scheduled_signature_count, status)
		 VALUES ($1,'test',1,1,5,5,1)`, pubkey); err != nil {
		t.Fatalf("seed key: %v", err)
	}
}

func mustMarshal(m proto.Message) []byte {
	body, err := proto.Marshal(m)
	if err != nil {
		panic(err)
	}
	return body
}

func marshalBatch(results ...*v1.AttackJobResult) []byte {
	return mustMarshal(&v1.AttackJobResultBatch{Results: results})
}

const resultQueue = "attack.result"

func dialAndDeclare(t *testing.T) *amqp.Conn {
	t.Helper()
	conn, err := amqp.Dial(amqpURL)
	if err != nil {
		t.Fatalf("amqp.Dial: %v", err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	if err := conn.DeclareQueue(resultQueue); err != nil {
		t.Fatalf("DeclareQueue: %v", err)
	}
	if err := conn.Qos(testBatchSize); err != nil {
		t.Fatalf("Qos: %v", err)
	}
	return conn
}

func waitFor(t *testing.T, what string, ok func() bool) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		if ok() {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", what)
}

func runHandler(t *testing.T, h *handler.Handler, conn *amqp.Conn) (context.CancelFunc, func()) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	deliveries, err := conn.Consume(resultQueue)
	if err != nil {
		t.Fatalf("Consume: %v", err)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = h.Run(ctx, handler.Adapt(ctx, deliveries))
	}()
	return cancel, func() { <-done }
}

func TestRunConsumesAndPersistsSuccess(t *testing.T) {
	h := newHandler(t)
	pubkey := testPubkeyBytes(1007)
	seedActiveKey(t, pubkey)

	recovered := testScalarBytes(1008)
	result := &v1.AttackJobResult{
		JobId:  newJobID(),
		Pubkey: pubkey,
		Curve:  v1.Curve_CURVE_SECP256K1,
		Algo:   v1.Algo_ALGO_ECDSA,
		Source: "test",
		Attempts: []*v1.AttemptResult{withAttemptKey(&v1.AttemptResult{
			Outcome:       v1.Outcome_OUTCOME_SUCCESS,
			WallTimeUs:    11,
			CompletedAtMs: 1_700_001_000_001,
			Payload:       &v1.AttemptResult_RecoveredPrivateKey{RecoveredPrivateKey: recovered},
		})},
		RecoverySignatures:     []*v1.SignatureRef{{R: testScalarBytes(1009), MsgHash: testScalarBytes(1010)}},
		WinningReduction:       "flatter",
		WinningReductionParams: "{}",
	}

	conn := dialAndDeclare(t)
	if err := conn.Publish(context.Background(), resultQueue, marshalBatch(result)); err != nil {
		t.Fatalf("Publish: %v", err)
	}
	cancel, wait := runHandler(t, h, conn)
	defer wait()
	defer cancel()

	waitFor(t, "key transition", func() bool {
		status, _ := keyState(t, pubkey)
		return status == 2
	})
	if n := chAttemptCount(t, pubkey); n != 1 {
		t.Fatalf("ClickHouse ledger cells = %d, want 1 (the SUCCESS attempt)", n)
	}
	if n := keyBreakClassCount(t, pubkey); n != 1 {
		t.Fatalf("bn.key_break_class rows = %d, want 1 (ClassHNP)", n)
	}
}

func TestRunPoisonNacksWithoutRequeue(t *testing.T) {
	h := newHandler(t)
	pubkey := testPubkeyBytes(1011)
	seedActiveKey(t, pubkey)

	validatorFail := marshalBatch(&v1.AttackJobResult{
		JobId: newJobID(),
		Attempts: []*v1.AttemptResult{withAttemptKey(&v1.AttemptResult{
			Outcome:       v1.Outcome_OUTCOME_FAILURE,
			CompletedAtMs: 1,
		})},
	})

	good := &v1.AttackJobResult{
		JobId:  newJobID(),
		Pubkey: pubkey,
		Curve:  v1.Curve_CURVE_SECP256K1,
		Algo:   v1.Algo_ALGO_ECDSA,
		Source: "test",
		Attempts: []*v1.AttemptResult{withAttemptKey(&v1.AttemptResult{
			Outcome:       v1.Outcome_OUTCOME_FAILURE,
			WallTimeUs:    1,
			CompletedAtMs: 1_700_002_000_001,
		})},
	}

	conn := dialAndDeclare(t)
	for _, p := range [][]byte{[]byte("garbage"), validatorFail, marshalBatch(good)} {
		if err := conn.Publish(context.Background(), resultQueue, p); err != nil {
			t.Fatalf("publish: %v", err)
		}
	}
	cancel, wait := runHandler(t, h, conn)
	defer wait()
	defer cancel()

	waitFor(t, "good message landed", func() bool {
		return chAttemptCount(t, pubkey) == 1
	})

	if n := keyBreakClassCount(t, pubkey); n != 0 {
		t.Fatalf("bn.key_break_class rows = %d, want 0 (a FAILURE records no break)", n)
	}
	status, _ := keyState(t, pubkey)
	if status != 1 {
		t.Fatalf("status = %d, want 1 (no SUCCESS in any delivery)", status)
	}
}

func TestRunHandlesReDeliveryIdempotently(t *testing.T) {
	h := newHandler(t)
	pubkey := testPubkeyBytes(1012)
	seedActiveKey(t, pubkey)

	recovered := testScalarBytes(1013)
	result := &v1.AttackJobResult{
		JobId:  newJobID(),
		Pubkey: pubkey,
		Curve:  v1.Curve_CURVE_SECP256K1,
		Algo:   v1.Algo_ALGO_ECDSA,
		Source: "test",
		Attempts: []*v1.AttemptResult{withAttemptKey(&v1.AttemptResult{
			Outcome:       v1.Outcome_OUTCOME_SUCCESS,
			WallTimeUs:    7,
			CompletedAtMs: 1_700_003_000_001,
			Payload:       &v1.AttemptResult_RecoveredPrivateKey{RecoveredPrivateKey: recovered},
		})},
		RecoverySignatures:     []*v1.SignatureRef{{R: testScalarBytes(1014), MsgHash: testScalarBytes(1015)}},
		WinningReduction:       "flatter",
		WinningReductionParams: "{}",
	}
	body := marshalBatch(result)

	conn := dialAndDeclare(t)
	for i := 0; i < 2; i++ {
		if err := conn.Publish(context.Background(), resultQueue, body); err != nil {
			t.Fatalf("publish #%d: %v", i, err)
		}
	}
	cancel, wait := runHandler(t, h, conn)
	defer wait()
	defer cancel()

	waitFor(t, "queue drained", func() bool {
		status, _ := keyState(t, pubkey)
		return status == 2
	})
	time.Sleep(200 * time.Millisecond)

	if n := keyBreakClassCount(t, pubkey); n != 1 {
		t.Fatalf("after re-delivery bn.key_break_class rows = %d, want 1 (idempotent break)", n)
	}
	if n := chAttemptCount(t, pubkey); n != 1 {
		t.Fatalf("after re-delivery ledger cells = %d, want 1 (AggregatingMergeTree collapses)", n)
	}
	_, got := keyState(t, pubkey)
	if string(got) != string(recovered) {
		t.Fatalf("recovered = %x, want %x", got, recovered)
	}
}
