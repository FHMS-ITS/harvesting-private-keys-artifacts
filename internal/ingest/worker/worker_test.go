package worker_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log/slog"
	"math/big"
	"os"
	"sort"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"google.golang.org/protobuf/proto"

	"bn/internal/curve"
	"bn/internal/dbtest"
	"bn/internal/dispatch"
	"bn/internal/eddsa"
	"bn/internal/ingest/worker"
	pgmig "bn/internal/migrations/pg"
	"bn/internal/pgstore"
	"bn/internal/registry"
	v1 "bn/schemas/gen/go/biased_nonces/v1"
)

var (
	pgURL string
	pool  *pgxpool.Pool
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
	pgURL, pool = pgu, p

	regDir, err := os.MkdirTemp("", "bn-registry-worker-test")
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

func newWorker(t *testing.T, source string) *worker.Worker {
	t.Helper()
	resetForPoolTest(t, source)
	pg := newTestStore()
	enableAllTargeting(t, pg, source)
	return worker.New(pg, freshSources(t),
		slog.New(slog.NewTextHandler(os.Stderr, nil)), nil)
}

func enableAllTargeting(t *testing.T, pg *pgstore.Store, source string) {
	t.Helper()
	ctx := context.Background()
	for _, bt := range []string{"zero", "common"} {
		for _, pos := range []string{"prefix", "suffix", "offset"} {
			if _, err := pool.Exec(ctx, `
				INSERT INTO bn.attack_targeting (source, bias_type, position, enabled, window_mode)
				VALUES ($1,$2,$3,true,'slide')
				ON CONFLICT (source, bias_type, position) DO UPDATE SET enabled=true, window_mode='slide'`,
				source, bt, pos); err != nil {
				t.Fatalf("enable targeting %s/%s: %v", bt, pos, err)
			}
		}
	}
	if err := pg.RefreshTargeting(ctx); err != nil {
		t.Fatalf("refresh targeting: %v", err)
	}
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

func jobsForPubkey(jobs []*v1.AttackJob, pubkey []byte) int {
	n := 0
	for _, j := range jobs {
		if bytes.Equal(j.Pubkey, pubkey) {
			n++
		}
	}
	return n
}

func seedParam(t *testing.T, curve v1.Curve, algo v1.Algo, sigCount int) {
	t.Helper()
	if _, err := pool.Exec(context.Background(), `
		INSERT INTO bn.attack_params
		  (curve, algo, bias_type, bias_position, bias_size, signature_count,
		   reduction, eliminate_alpha, normalized)
		VALUES ($1,$2,1,1,128,$3,'flatter',true,false)`,
		int16(curve), int16(algo), sigCount); err != nil {
		t.Fatalf("seedParam: %v", err)
	}
}

func seedGridColumn(t *testing.T, biasSize, breakover, cap int) {
	t.Helper()
	for sc := breakover; sc <= cap; sc++ {
		if _, err := pool.Exec(context.Background(), `
			INSERT INTO bn.attack_params
			  (curve, algo, bias_type, bias_position, bias_size, signature_count,
			   reduction, eliminate_alpha, normalized)
			VALUES (1,1,1,1,$1,$2,'flatter',true,false)`,
			biasSize, sc); err != nil {
			t.Fatalf("seedGridColumn(bias %d, count %d): %v", biasSize, sc, err)
		}
	}
}

func jobParamBiasSizes(jobs []*v1.AttackJob, pubkey []byte) []int {
	var sizes []int
	for _, j := range jobs {
		if !bytes.Equal(j.Pubkey, pubkey) {
			continue
		}
		for _, p := range j.Params {
			sizes = append(sizes, int(p.BiasSize))
		}
	}
	sort.Ints(sizes)
	return sizes
}

func jobWindowBiasSizes(t *testing.T, jobs []*v1.AttackJob, pubkey []byte) []int {
	t.Helper()
	var sizes []int
	for _, j := range jobs {
		if !bytes.Equal(j.Pubkey, pubkey) {
			continue
		}
		for _, p := range j.Params {
			if len(p.WindowOffsets) == 0 {
				t.Fatalf("job for pubkey %x carries a param with no window plan (not windowed)", pubkey)
			}
			for range p.WindowOffsets {
				sizes = append(sizes, int(p.BiasSize))
			}
		}
	}
	sort.Ints(sizes)
	return sizes
}

func testScalar(c curve.Curve, seed uint64) *big.Int {
	var b [8]byte
	binary.BigEndian.PutUint64(b[:], seed)
	h := sha256.Sum256(b[:])
	x := new(big.Int).SetBytes(h[:])
	n := c.Order()
	nm1 := new(big.Int).Sub(n, big.NewInt(1))
	x.Mod(x, nm1)
	x.Add(x, big.NewInt(1))
	return x
}

func testPubkey(c curve.Curve, seed uint64) []byte {
	return c.SEC1Compress(c.ScalarMulGenerator(testScalar(c, seed)))
}

func testSig(c curve.Curve, dSeed, kSeed, hSeed uint64) *v1.Signature {
	d := testScalar(c, dSeed)
	k := testScalar(c, kSeed)
	h := testScalar(c, hSeed)
	r, s := signECDSA(c, d, k, h)
	return &v1.Signature{MsgHash: fwBytes(c, h), R: r, S: s}
}

func marshal(t *testing.T, b *v1.Bundle) []byte {
	t.Helper()
	body, err := proto.Marshal(&v1.SubmitRequest{Bundle: b})
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	return body
}

func keyState(t *testing.T, pubkey []byte) (count int64, status int16, recovered []byte) {
	t.Helper()
	err := pool.QueryRow(context.Background(),
		"SELECT signature_count, status, recovered_private_key FROM bn.keys WHERE pubkey=$1",
		pubkey).Scan(&count, &status, &recovered)
	if err != nil {
		t.Fatalf("keyState: %v", err)
	}
	return
}

func pendingScheduleCount(t *testing.T) int {
	t.Helper()
	var n int
	if err := pool.QueryRow(context.Background(),
		"SELECT count(*) FROM bn.pending_schedule").Scan(&n); err != nil {
		t.Fatalf("pendingScheduleCount: %v", err)
	}
	return n
}

func TestHandleStoresAndSchedules(t *testing.T) {
	c := curve.Secp256k1
	w := newWorker(t, "src")
	ctx := context.Background()
	seedParam(t, v1.Curve_CURVE_SECP256K1, v1.Algo_ALGO_ECDSA, 2)
	pubkey := testPubkey(c, 1001)
	b := &v1.Bundle{
		Pubkey: pubkey, Curve: v1.Curve_CURVE_SECP256K1, Algo: v1.Algo_ALGO_ECDSA, Source: "src",
		Signatures: []*v1.Signature{testSig(c, 1001, 1002, 1003), testSig(c, 1001, 1004, 1005)},
	}
	if err := w.Handle(ctx, marshal(t, b)); err != nil {
		t.Fatalf("Handle: %v", err)
	}
	count, status, _ := keyState(t, pubkey)
	if count != 2 || status != 1 {
		t.Fatalf("key count/status = %d/%d, want 2/1", count, status)
	}
	if n := jobsForPubkey(driveDispatch(t), pubkey); n != 1 {
		t.Fatalf("published jobs = %d, want 1", n)
	}
}

func TestHandlePersistsSignatureMetadata(t *testing.T) {
	c := curve.Secp256k1
	w := newWorker(t, "src")
	ctx := context.Background()
	seedParam(t, v1.Curve_CURVE_SECP256K1, v1.Algo_ALGO_ECDSA, 1)
	pubkey := testPubkey(c, 14001)
	sig := testSig(c, 14001, 14002, 14003)
	sig.Metadata = map[string]string{"blk": "850000", "txid": "abcd"}
	b := &v1.Bundle{
		Pubkey: pubkey, Curve: v1.Curve_CURVE_SECP256K1, Algo: v1.Algo_ALGO_ECDSA, Source: "src",
		Signatures: []*v1.Signature{sig},
	}
	if err := w.Handle(ctx, marshal(t, b)); err != nil {
		t.Fatalf("Handle: %v", err)
	}
	var blk, txid string
	if err := pool.QueryRow(ctx, `
		SELECT s.metadata->>'blk', s.metadata->>'txid'
		FROM bn.signatures s JOIN bn.pubkeys pk ON pk.key_id = s.key_id
		WHERE pk.pubkey = $1`, pubkey).Scan(&blk, &txid); err != nil {
		t.Fatalf("read persisted signature metadata: %v", err)
	}
	if blk != "850000" || txid != "abcd" {
		t.Fatalf("persisted metadata = blk %q txid %q, want blk 850000 txid abcd", blk, txid)
	}
}

func TestHandleDedupKeepsFirstSigMetadata(t *testing.T) {
	c := curve.Secp256k1
	w := newWorker(t, "src")
	ctx := context.Background()
	seedParam(t, v1.Curve_CURVE_SECP256K1, v1.Algo_ALGO_ECDSA, 1)
	pubkey := testPubkey(c, 15001)
	base := testSig(c, 15001, 15002, 15003)
	first := &v1.Signature{MsgHash: base.MsgHash, R: base.R, S: base.S, Metadata: map[string]string{"blk": "111"}}
	second := &v1.Signature{MsgHash: base.MsgHash, R: base.R, S: base.S, Metadata: map[string]string{"blk": "222"}}
	b := &v1.Bundle{
		Pubkey: pubkey, Curve: v1.Curve_CURVE_SECP256K1, Algo: v1.Algo_ALGO_ECDSA, Source: "src",
		Signatures: []*v1.Signature{first, second},
	}
	if err := w.Handle(ctx, marshal(t, b)); err != nil {
		t.Fatalf("Handle: %v", err)
	}
	var blk string
	var rows int
	if err := pool.QueryRow(ctx, `
		SELECT count(*), max(s.metadata->>'blk')
		FROM bn.signatures s JOIN bn.pubkeys pk ON pk.key_id = s.key_id
		WHERE pk.pubkey = $1`, pubkey).Scan(&rows, &blk); err != nil {
		t.Fatalf("read stored sig metadata: %v", err)
	}
	if rows != 1 {
		t.Fatalf("stored rows = %d, want 1 (within-bundle dup collapses)", rows)
	}
	if blk != "111" {
		t.Fatalf("stored metadata blk = %q, want 111 (first-seen sig wins)", blk)
	}
}

func TestHandleDedupsWithinBundleDuplicate(t *testing.T) {
	c := curve.Secp256k1
	w := newWorker(t, "src")
	ctx := context.Background()
	seedParam(t, v1.Curve_CURVE_SECP256K1, v1.Algo_ALGO_ECDSA, 2)
	pubkey := testPubkey(c, 13001)
	sig := testSig(c, 13001, 13002, 13003)
	other := testSig(c, 13001, 13004, 13005)
	b := &v1.Bundle{
		Pubkey: pubkey, Curve: v1.Curve_CURVE_SECP256K1, Algo: v1.Algo_ALGO_ECDSA, Source: "src",
		Signatures: []*v1.Signature{sig, sig, other},
	}
	if err := w.Handle(ctx, marshal(t, b)); err != nil {
		t.Fatalf("Handle: %v", err)
	}
	if count, _, _ := keyState(t, pubkey); count != 2 {
		t.Fatalf("signature_count = %d, want 2 (the within-bundle duplicate counts once)", count)
	}
	var rows int64
	if err := pool.QueryRow(ctx,
		`SELECT count(*) FROM bn.signatures s JOIN bn.pubkeys p ON p.key_id = s.key_id WHERE p.pubkey=$1`,
		pubkey).Scan(&rows); err != nil {
		t.Fatalf("count stored signatures: %v", err)
	}
	if rows != 2 {
		t.Fatalf("stored signature rows = %d, want 2 (distinct (r, msg_hash))", rows)
	}
}

func fwBytes(c curve.Curve, x *big.Int) []byte {
	b := make([]byte, c.FieldBytes())
	x.FillBytes(b)
	return b
}

func signECDSA(c curve.Curve, d, k, m *big.Int) (r, s []byte) {
	n := c.Order()
	rInt := new(big.Int).Mod(c.ScalarMulGenerator(k).X, n)
	kInv := new(big.Int).ModInverse(k, n)
	sInt := new(big.Int).Add(m, new(big.Int).Mul(rInt, d))
	sInt.Mul(sInt, kInv).Mod(sInt, n)
	return fwBytes(c, rInt), fwBytes(c, sInt)
}

func dupNonceBundle(c curve.Curve, source string, d, k, m1, m2 *big.Int) *v1.Bundle {
	r1, s1 := signECDSA(c, d, k, m1)
	r2, s2 := signECDSA(c, d, k, m2)
	return &v1.Bundle{
		Pubkey: c.SEC1Compress(c.ScalarMulGenerator(d)),
		Curve:  v1.Curve(c), Algo: v1.Algo_ALGO_ECDSA, Source: source,
		Signatures: []*v1.Signature{
			{MsgHash: fwBytes(c, m1), R: r1, S: s1},
			{MsgHash: fwBytes(c, m2), R: r2, S: s2},
		},
	}
}

func kEqualDBundle(c curve.Curve, source string, d, m *big.Int) *v1.Bundle {
	r, s := signECDSA(c, d, d, m)
	return &v1.Bundle{
		Pubkey: c.SEC1Compress(c.ScalarMulGenerator(d)),
		Curve:  v1.Curve(c), Algo: v1.Algo_ALGO_ECDSA, Source: source,
		Signatures: []*v1.Signature{{MsgHash: fwBytes(c, m), R: r, S: s}},
	}
}

func kEqualsQxBundle(c curve.Curve, source string, d, m *big.Int) *v1.Bundle {
	qx := new(big.Int).Mod(c.ScalarMulGenerator(d).X, c.Order())
	r, s := signECDSA(c, d, qx, m)
	return &v1.Bundle{
		Pubkey: c.SEC1Compress(c.ScalarMulGenerator(d)),
		Curve:  v1.Curve(c), Algo: v1.Algo_ALGO_ECDSA, Source: source,
		Signatures: []*v1.Signature{{MsgHash: fwBytes(c, m), R: r, S: s}},
	}
}

func signSchnorrBytes(c curve.Curve, d, k, m *big.Int) (r, s []byte) {
	n := c.Order()
	dCanon, pX := c.EvenYCanonical(d)
	rPoint := c.ScalarMulGenerator(k)
	kEff := new(big.Int).Set(k)
	if rPoint.Y.Bit(0) == 1 {
		kEff.Sub(n, k)
	}
	rInt := new(big.Int).Set(rPoint.X)
	e := c.Bip340Challenge(rInt, pX, m)
	sInt := new(big.Int).Add(kEff, new(big.Int).Mul(e, dCanon))
	sInt.Mod(sInt, n)
	return fwBytes(c, rInt), fwBytes(c, sInt)
}

func schnorrPubkey(c curve.Curve, d *big.Int) []byte {
	_, pX := c.EvenYCanonical(d)
	return fwBytes(c, pX)
}

func dupNonceBundleSchnorr(c curve.Curve, source string, d, k, m1, m2 *big.Int) *v1.Bundle {
	r1, s1 := signSchnorrBytes(c, d, k, m1)
	r2, s2 := signSchnorrBytes(c, d, k, m2)
	return &v1.Bundle{
		Pubkey: schnorrPubkey(c, d),
		Curve:  v1.Curve(c), Algo: v1.Algo_ALGO_SCHNORR, Source: source,
		Signatures: []*v1.Signature{
			{MsgHash: fwBytes(c, m1), R: r1, S: s1},
			{MsgHash: fwBytes(c, m2), R: r2, S: s2},
		},
	}
}

func kEqualDBundleSchnorr(c curve.Curve, source string, d, m *big.Int) *v1.Bundle {
	r, s := signSchnorrBytes(c, d, d, m)
	return &v1.Bundle{
		Pubkey: schnorrPubkey(c, d),
		Curve:  v1.Curve(c), Algo: v1.Algo_ALGO_SCHNORR, Source: source,
		Signatures: []*v1.Signature{{MsgHash: fwBytes(c, m), R: r, S: s}},
	}
}

func hEqualDBundle(c curve.Curve, source string, d, m *big.Int) *v1.Bundle {
	r, s := signECDSA(c, d, m, m)
	return &v1.Bundle{
		Pubkey: c.SEC1Compress(c.ScalarMulGenerator(d)),
		Curve:  v1.Curve(c), Algo: v1.Algo_ALGO_ECDSA, Source: source,
		Signatures: []*v1.Signature{{MsgHash: fwBytes(c, m), R: r, S: s}},
	}
}

func hEqualDBundleSchnorr(c curve.Curve, source string, d, m *big.Int) *v1.Bundle {
	r, s := signSchnorrBytes(c, d, m, m)
	return &v1.Bundle{
		Pubkey: schnorrPubkey(c, d),
		Curve:  v1.Curve(c), Algo: v1.Algo_ALGO_SCHNORR, Source: source,
		Signatures: []*v1.Signature{{MsgHash: fwBytes(c, m), R: r, S: s}},
	}
}

func recoveryClassFor(t *testing.T, pubkey []byte, source string) int16 {
	t.Helper()
	rows, err := pool.Query(context.Background(),
		`SELECT DISTINCT class FROM bn.key_break_class WHERE pubkey=$1 AND source=$2`,
		pubkey, source)
	if err != nil {
		t.Fatalf("query key_break_class: %v", err)
	}
	defer rows.Close()
	var classes []int16
	for rows.Next() {
		var c int16
		if err := rows.Scan(&c); err != nil {
			t.Fatalf("scan class: %v", err)
		}
		classes = append(classes, c)
	}
	if err := rows.Err(); err != nil {
		t.Fatalf("iterate class: %v", err)
	}
	if len(classes) != 1 {
		t.Fatalf("distinct key_break_class rows = %d, want 1", len(classes))
	}
	return classes[0]
}

func recoveryClassesFor(t *testing.T, pubkey []byte, source string) []int16 {
	t.Helper()
	rows, err := pool.Query(context.Background(),
		`SELECT DISTINCT class FROM bn.key_break_class WHERE pubkey=$1 AND source=$2 ORDER BY class`,
		pubkey, source)
	if err != nil {
		t.Fatalf("query key_break_class: %v", err)
	}
	defer rows.Close()
	var classes []int16
	for rows.Next() {
		var c int16
		if err := rows.Scan(&c); err != nil {
			t.Fatalf("scan class: %v", err)
		}
		classes = append(classes, c)
	}
	if err := rows.Err(); err != nil {
		t.Fatalf("iterate class: %v", err)
	}
	return classes
}

func replayPairsFor(t *testing.T, pubkey []byte, source string) [][2][]byte {
	t.Helper()
	rows, err := pool.Query(context.Background(),
		`SELECT replay FROM bn.key_break_class WHERE pubkey=$1 AND source=$2`,
		pubkey, source)
	if err != nil {
		t.Fatalf("query key_break_class replay: %v", err)
	}
	defer rows.Close()
	var out [][2][]byte
	for rows.Next() {
		var raw []byte
		if err := rows.Scan(&raw); err != nil {
			t.Fatalf("scan replay: %v", err)
		}
		if raw == nil {
			continue
		}
		var blob struct {
			Signatures []struct {
				R       string `json:"r"`
				MsgHash string `json:"msg_hash"`
			} `json:"signatures"`
		}
		if err := json.Unmarshal(raw, &blob); err != nil {
			t.Fatalf("parse replay: %v", err)
		}
		for _, s := range blob.Signatures {
			r, err := hex.DecodeString(s.R)
			if err != nil {
				t.Fatalf("decode replay r %q: %v", s.R, err)
			}
			h, err := hex.DecodeString(s.MsgHash)
			if err != nil {
				t.Fatalf("decode replay msg_hash %q: %v", s.MsgHash, err)
			}
			out = append(out, [2][]byte{r, h})
		}
	}
	if err := rows.Err(); err != nil {
		t.Fatalf("iterate replay: %v", err)
	}
	return out
}

func containsPair(set [][2][]byte, wantR, wantH []byte) bool {
	for _, g := range set {
		if bytes.Equal(g[0], wantR) && bytes.Equal(g[1], wantH) {
			return true
		}
	}
	return false
}

func TestHandleDupNonceRecordsRecoveries(t *testing.T) {
	c := curve.Secp256r1
	w := newWorker(t, "src")
	ctx := context.Background()
	seedParam(t, v1.Curve(c), v1.Algo_ALGO_ECDSA, 2)
	d := testScalar(c, 2001)
	k := testScalar(c, 2002)
	m1 := testScalar(c, 2003)
	m2 := testScalar(c, 2004)
	b := dupNonceBundle(c, "src", d, k, m1, m2)

	if err := w.Handle(ctx, marshal(t, b)); err != nil {
		t.Fatalf("Handle: %v", err)
	}
	if _, status, _ := keyState(t, b.Pubkey); status != 2 {
		t.Fatalf("status = %d, want 2 (BROKEN)", status)
	}

	wantR := fwBytes(c, new(big.Int).Mod(c.ScalarMulGenerator(k).X, c.Order()))
	got := replayPairsFor(t, b.Pubkey, "src")
	if len(got) != 2 {
		t.Fatalf("replay signature pairs = %d, want 2", len(got))
	}
	for _, m := range []*big.Int{m1, m2} {
		if !containsPair(got, wantR, fwBytes(c, m)) {
			t.Errorf("missing replay pair (r=%x, msg_hash=%x)", wantR, fwBytes(c, m))
		}
	}
	if class := recoveryClassFor(t, b.Pubkey, "src"); class != 2 {
		t.Fatalf("key_break_class = %d, want 2 (intra_key_reuse / dup-nonce)", class)
	}
}

func TestHandleDupNonceRecoveriesIdempotent(t *testing.T) {
	c := curve.Secp256r1
	w := newWorker(t, "src")
	ctx := context.Background()
	seedParam(t, v1.Curve(c), v1.Algo_ALGO_ECDSA, 2)
	b := dupNonceBundle(c, "src", testScalar(c, 3001), testScalar(c, 3002), testScalar(c, 3003), testScalar(c, 3004))
	body := marshal(t, b)

	for i := 0; i < 2; i++ {
		if err := w.Handle(ctx, body); err != nil {
			t.Fatalf("Handle delivery %d: %v", i, err)
		}
	}
	if got := replayPairsFor(t, b.Pubkey, "src"); len(got) != 2 {
		t.Fatalf("after re-delivery replay pairs = %d, want 2 (idempotent)", len(got))
	}
}

func TestHandleNoRecoveryRecordsNothing(t *testing.T) {
	c := curve.Secp256k1
	w := newWorker(t, "src")
	ctx := context.Background()
	seedParam(t, v1.Curve_CURVE_SECP256K1, v1.Algo_ALGO_ECDSA, 2)
	pubkey := testPubkey(c, 4001)
	b := &v1.Bundle{
		Pubkey: pubkey, Curve: v1.Curve_CURVE_SECP256K1, Algo: v1.Algo_ALGO_ECDSA, Source: "src",
		Signatures: []*v1.Signature{testSig(c, 4001, 4002, 4003), testSig(c, 4001, 4004, 4005)},
	}
	if err := w.Handle(ctx, marshal(t, b)); err != nil {
		t.Fatalf("Handle: %v", err)
	}
	if got := replayPairsFor(t, pubkey, "src"); len(got) != 0 {
		t.Fatalf("replay pairs = %d, want 0 (no recovery)", len(got))
	}
}

func TestHandleRecoversDupNonce(t *testing.T) {
	for _, c := range []curve.Curve{curve.Secp256r1, curve.BrainpoolP256r1} {
		t.Run(fmt.Sprint(c), func(t *testing.T) {
			w := newWorker(t, "src")
			ctx := context.Background()
			d := testScalar(c, 5001)
			k := testScalar(c, 5002)
			b := dupNonceBundle(c, "src", d, k, testScalar(c, 5003), testScalar(c, 5004))
			if err := w.Handle(ctx, marshal(t, b)); err != nil {
				t.Fatalf("Handle: %v", err)
			}
			_, status, recovered := keyState(t, b.Pubkey)
			if status != 2 {
				t.Fatalf("status = %d, want 2 (BROKEN)", status)
			}
			want := fwBytes(c, d)
			if string(recovered) != string(want) {
				t.Fatalf("recovered %x, want %x", recovered, want)
			}
			if n := pendingScheduleCount(t); n != 0 {
				t.Fatalf("recovering (broken) key enqueued %d pending_schedule rows, want 0", n)
			}
		})
	}
}

func TestHandleRecoversDupNonceSchnorr(t *testing.T) {
	c := curve.Secp256k1
	w := newWorker(t, "src")
	ctx := context.Background()
	d := testScalar(c, 15001)
	k := testScalar(c, 15002)
	b := dupNonceBundleSchnorr(c, "src", d, k, testScalar(c, 15003), testScalar(c, 15004))
	if err := w.Handle(ctx, marshal(t, b)); err != nil {
		t.Fatalf("Handle: %v", err)
	}
	_, status, recovered := keyState(t, b.Pubkey)
	if status != 2 {
		t.Fatalf("status = %d, want 2 (BROKEN)", status)
	}
	dCanon, _ := c.EvenYCanonical(d)
	if string(recovered) != string(fwBytes(c, dCanon)) {
		t.Fatalf("recovered %x, want %x", recovered, fwBytes(c, dCanon))
	}
	if n := pendingScheduleCount(t); n != 0 {
		t.Fatalf("recovering (broken) key enqueued %d pending_schedule rows, want 0", n)
	}
	if cause := recoveryClassFor(t, b.Pubkey, "src"); cause != 2 {
		t.Fatalf("key_break_class = %d, want 2 (intra_key_reuse / dup-nonce)", cause)
	}
}

func TestHandleRecoversKEqualDSchnorr(t *testing.T) {
	c := curve.Secp256k1
	w := newWorker(t, "src")
	ctx := context.Background()
	d := testScalar(c, 16001)
	b := kEqualDBundleSchnorr(c, "src", d, testScalar(c, 16002))
	if err := w.Handle(ctx, marshal(t, b)); err != nil {
		t.Fatalf("Handle: %v", err)
	}
	_, status, recovered := keyState(t, b.Pubkey)
	if status != 2 {
		t.Fatalf("status = %d, want 2 (BROKEN)", status)
	}
	dCanon, _ := c.EvenYCanonical(d)
	if string(recovered) != string(fwBytes(c, dCanon)) {
		t.Fatalf("recovered %x, want %x", recovered, fwBytes(c, dCanon))
	}
	if cause := recoveryClassFor(t, b.Pubkey, "src"); cause != 3 {
		t.Fatalf("key_break_class = %d, want 3 (k_eq_d)", cause)
	}
}

func TestHandleRecoversDupNonceEdDSA(t *testing.T) {
	ctx := context.Background()
	for _, c := range eddsa.All {
		w := newWorker(t, "src")
		a := eddsaTestScalar(c, 17001)
		k := eddsaTestScalar(c, 17002)
		b := dupNonceBundleEdDSA(c, "src", a, k, eddsaTestScalar(c, 17003), eddsaTestScalar(c, 17004))
		if err := w.Handle(ctx, marshal(t, b)); err != nil {
			t.Fatalf("%s Handle: %v", c.CanonicalName(), err)
		}
		_, status, recovered := keyState(t, b.Pubkey)
		if status != 2 {
			t.Fatalf("%s status = %d, want 2 (BROKEN)", c.CanonicalName(), status)
		}
		if !bytes.Equal(recovered, eddsaBytes(c, a)) {
			t.Fatalf("%s recovered %x, want %x", c.CanonicalName(), recovered, eddsaBytes(c, a))
		}
		if cause := recoveryClassFor(t, b.Pubkey, "src"); cause != 2 {
			t.Fatalf("%s key_break_class = %d, want 2 (intra_key_reuse / dup-nonce)", c.CanonicalName(), cause)
		}
	}
}

func TestHandleRecoversKEqualDEdDSA(t *testing.T) {
	ctx := context.Background()
	for _, c := range eddsa.All {
		w := newWorker(t, "src")
		a := eddsaTestScalar(c, 18001)
		b := kEqualDBundleEdDSA(c, "src", a, eddsaTestScalar(c, 18002))
		if err := w.Handle(ctx, marshal(t, b)); err != nil {
			t.Fatalf("%s Handle: %v", c.CanonicalName(), err)
		}
		_, status, recovered := keyState(t, b.Pubkey)
		if status != 2 {
			t.Fatalf("%s status = %d, want 2 (BROKEN)", c.CanonicalName(), status)
		}
		if !bytes.Equal(recovered, eddsaBytes(c, a)) {
			t.Fatalf("%s recovered %x, want %x", c.CanonicalName(), recovered, eddsaBytes(c, a))
		}
		if cause := recoveryClassFor(t, b.Pubkey, "src"); cause != 3 {
			t.Fatalf("%s key_break_class = %d, want 3 (k_eq_d)", c.CanonicalName(), cause)
		}
	}
}

func TestHandleRecoversHEqualsH(t *testing.T) {
	c := curve.Secp256k1
	ctx := context.Background()
	t.Run("ecdsa", func(t *testing.T) {
		w := newWorker(t, "src")
		d := testScalar(c, 19001)
		b := hEqualDBundle(c, "src", d, testScalar(c, 19002))
		if err := w.Handle(ctx, marshal(t, b)); err != nil {
			t.Fatalf("Handle: %v", err)
		}
		_, status, recovered := keyState(t, b.Pubkey)
		if status != 2 {
			t.Fatalf("status = %d, want 2 (BROKEN)", status)
		}
		if !bytes.Equal(recovered, fwBytes(c, d)) {
			t.Fatalf("recovered %x, want %x", recovered, fwBytes(c, d))
		}
		if cause := recoveryClassFor(t, b.Pubkey, "src"); cause != 6 {
			t.Fatalf("key_break_class = %d, want 6 (k_eq_h / nonce-is-hash)", cause)
		}
	})
	t.Run("schnorr", func(t *testing.T) {
		w := newWorker(t, "src")
		d := testScalar(c, 19011)
		b := hEqualDBundleSchnorr(c, "src", d, testScalar(c, 19012))
		if err := w.Handle(ctx, marshal(t, b)); err != nil {
			t.Fatalf("Handle: %v", err)
		}
		_, status, recovered := keyState(t, b.Pubkey)
		if status != 2 {
			t.Fatalf("status = %d, want 2 (BROKEN)", status)
		}
		dCanon, _ := c.EvenYCanonical(d)
		if !bytes.Equal(recovered, fwBytes(c, dCanon)) {
			t.Fatalf("recovered %x, want %x", recovered, fwBytes(c, dCanon))
		}
		if cause := recoveryClassFor(t, b.Pubkey, "src"); cause != 6 {
			t.Fatalf("key_break_class = %d, want 6 (k_eq_h / nonce-is-hash)", cause)
		}
	})
}

func TestHandleRecoversKEqualsQx(t *testing.T) {
	c := curve.Secp256k1
	ctx := context.Background()
	w := newWorker(t, "src")
	d := testScalar(c, 19101)
	b := kEqualsQxBundle(c, "src", d, testScalar(c, 19102))
	if err := w.Handle(ctx, marshal(t, b)); err != nil {
		t.Fatalf("Handle: %v", err)
	}
	_, status, recovered := keyState(t, b.Pubkey)
	if status != 2 {
		t.Fatalf("status = %d, want 2 (BROKEN)", status)
	}
	if !bytes.Equal(recovered, fwBytes(c, d)) {
		t.Fatalf("recovered %x, want %x", recovered, fwBytes(c, d))
	}
	if cause := recoveryClassFor(t, b.Pubkey, "src"); cause != 7 {
		t.Fatalf("key_break_class = %d, want 7 (k_eq_qx)", cause)
	}
}

func TestHandleRecoversHEqualsHEdDSA(t *testing.T) {
	ctx := context.Background()
	for _, c := range eddsa.All {
		w := newWorker(t, "src")
		a := eddsaTestScalar(c, 19101)
		cand := eddsaTestScalar(c, 19102)
		b := hEqualDBundleEdDSA(c, "src", a, cand, eddsaTestScalar(c, 19103))
		if err := w.Handle(ctx, marshal(t, b)); err != nil {
			t.Fatalf("%s Handle: %v", c.CanonicalName(), err)
		}
		_, status, recovered := keyState(t, b.Pubkey)
		if status != 2 {
			t.Fatalf("%s status = %d, want 2 (BROKEN)", c.CanonicalName(), status)
		}
		if !bytes.Equal(recovered, eddsaBytes(c, a)) {
			t.Fatalf("%s recovered %x, want %x", c.CanonicalName(), recovered, eddsaBytes(c, a))
		}
		if cause := recoveryClassFor(t, b.Pubkey, "src"); cause != 6 {
			t.Fatalf("%s key_break_class = %d, want 6 (k_eq_h / nonce-is-hash)", c.CanonicalName(), cause)
		}
	}
}

func eddsaTestScalar(c eddsa.Curve, seed uint64) *big.Int {
	h := sha256.Sum256(binary.BigEndian.AppendUint64(nil, seed))
	x := new(big.Int).SetBytes(h[:])
	x.Mod(x, new(big.Int).Sub(c.Order(), big.NewInt(1)))
	x.Add(x, big.NewInt(1))
	return x
}

func eddsaBytes(c eddsa.Curve, x *big.Int) []byte {
	out := make([]byte, c.EncodingLen())
	x.FillBytes(out)
	return out
}

func signEdDSABytes(c eddsa.Curve, a, k, e *big.Int) (rEnc, s []byte) {
	n := c.Order()
	rEnc = c.ScalarMulBaseEncoded(k)
	ss := new(big.Int).Mul(e, a)
	ss.Add(ss, k)
	ss.Mod(ss, n)
	return rEnc, eddsaBytes(c, ss)
}

func eddsaFixtureMeta() map[string]string {
	return map[string]string{"m": hex.EncodeToString([]byte("eddsa-recovery-fixture"))}
}

func dupNonceBundleEdDSA(c eddsa.Curve, source string, a, k, e1, e2 *big.Int) *v1.Bundle {
	rEnc, s1 := signEdDSABytes(c, a, k, e1)
	_, s2 := signEdDSABytes(c, a, k, e2)
	cand := eddsaBytes(c, new(big.Int).Add(k, big.NewInt(1)))
	return &v1.Bundle{
		Pubkey: c.ScalarMulBaseEncoded(a),
		Curve:  v1.Curve(c), Algo: v1.Algo_ALGO_EDDSA, Source: source,
		Signatures: []*v1.Signature{
			{MsgHash: eddsaBytes(c, e1), R: rEnc, S: s1, EddsaNonceHash: cand, Metadata: eddsaFixtureMeta()},
			{MsgHash: eddsaBytes(c, e2), R: rEnc, S: s2, EddsaNonceHash: cand, Metadata: eddsaFixtureMeta()},
		},
	}
}

func kEqualDBundleEdDSA(c eddsa.Curve, source string, a, e *big.Int) *v1.Bundle {
	rEnc, s := signEdDSABytes(c, a, a, e)
	cand := eddsaBytes(c, new(big.Int).Add(a, big.NewInt(1)))
	return &v1.Bundle{
		Pubkey: c.ScalarMulBaseEncoded(a),
		Curve:  v1.Curve(c), Algo: v1.Algo_ALGO_EDDSA, Source: source,
		Signatures: []*v1.Signature{{MsgHash: eddsaBytes(c, e), R: rEnc, S: s, EddsaNonceHash: cand, Metadata: eddsaFixtureMeta()}},
	}
}

func hEqualDBundleEdDSA(c eddsa.Curve, source string, a, cand, e *big.Int) *v1.Bundle {
	rEnc, s := signEdDSABytes(c, a, cand, e)
	return &v1.Bundle{
		Pubkey: c.ScalarMulBaseEncoded(a),
		Curve:  v1.Curve(c), Algo: v1.Algo_ALGO_EDDSA, Source: source,
		Signatures: []*v1.Signature{{MsgHash: eddsaBytes(c, e), R: rEnc, S: s, EddsaNonceHash: eddsaBytes(c, cand), Metadata: eddsaFixtureMeta()}},
	}
}

func TestHandleRecoversDupNonceUnderCap(t *testing.T) {
	c := curve.Secp256k1
	w := newWorker(t, "src")
	ctx := context.Background()
	d := testScalar(c, 14001)
	k := testScalar(c, 14002)

	var sigs []*v1.Signature
	for i := 0; i < 30; i++ {
		m := testScalar(c, uint64(14100+i))
		r, s := signECDSA(c, d, k, m)
		sigs = append(sigs, &v1.Signature{MsgHash: fwBytes(c, m), R: r, S: s})
	}
	for i := 0; i < 2000; i++ {
		sigs = append(sigs, &v1.Signature{
			MsgHash: sigs[0].MsgHash, R: sigs[0].R, S: sigs[0].S,
		})
	}
	b := &v1.Bundle{
		Pubkey: c.SEC1Compress(c.ScalarMulGenerator(d)),
		Curve:  v1.Curve_CURVE_SECP256K1, Algo: v1.Algo_ALGO_ECDSA, Source: "src",
		Signatures: sigs,
	}
	if err := w.Handle(ctx, marshal(t, b)); err != nil {
		t.Fatalf("Handle: %v", err)
	}
	_, status, recovered := keyState(t, b.Pubkey)
	if status != 2 {
		t.Fatalf("status = %d, want 2 (BROKEN) — recovery must survive the per-r cap", status)
	}
	if string(recovered) != string(fwBytes(c, d)) {
		t.Fatalf("recovered %x, want %x", recovered, fwBytes(c, d))
	}
}

func TestHandleRecoversKEqualD(t *testing.T) {
	for _, c := range []curve.Curve{curve.Secp256k1, curve.Secp256r1} {
		t.Run(fmt.Sprint(c), func(t *testing.T) {
			w := newWorker(t, "src")
			ctx := context.Background()
			d := testScalar(c, 12001)
			b := kEqualDBundle(c, "src", d, testScalar(c, 12002))
			if err := w.Handle(ctx, marshal(t, b)); err != nil {
				t.Fatalf("Handle: %v", err)
			}
			_, status, recovered := keyState(t, b.Pubkey)
			if status != 2 {
				t.Fatalf("status = %d, want 2 (BROKEN)", status)
			}
			if string(recovered) != string(fwBytes(c, d)) {
				t.Fatalf("recovered %x, want %x", recovered, fwBytes(c, d))
			}
			if n := pendingScheduleCount(t); n != 0 {
				t.Fatalf("recovering (broken) key enqueued %d pending_schedule rows, want 0", n)
			}
			if got := replayPairsFor(t, b.Pubkey, "src"); len(got) != 1 {
				t.Fatalf("replay pairs = %d, want 1 (single k==d signature)", len(got))
			}
			if cause := recoveryClassFor(t, b.Pubkey, "src"); cause != 3 {
				t.Fatalf("key_break_class = %d, want 3 (k_eq_d)", cause)
			}
		})
	}
}

func TestHandleKEqualDTakesPrecedenceOverDupNonce(t *testing.T) {
	c := curve.Secp256k1
	w := newWorker(t, "src")
	ctx := context.Background()
	d := testScalar(c, 12101)
	mk := testScalar(c, 12102)
	rk, sk := signECDSA(c, d, d, mk)
	k2 := testScalar(c, 12103)
	mA, mB := testScalar(c, 12104), testScalar(c, 12105)
	r1, s1 := signECDSA(c, d, k2, mA)
	r2, s2 := signECDSA(c, d, k2, mB)
	b := &v1.Bundle{
		Pubkey: c.SEC1Compress(c.ScalarMulGenerator(d)),
		Curve:  v1.Curve(c), Algo: v1.Algo_ALGO_ECDSA, Source: "src",
		Signatures: []*v1.Signature{
			{MsgHash: fwBytes(c, mk), R: rk, S: sk},
			{MsgHash: fwBytes(c, mA), R: r1, S: s1},
			{MsgHash: fwBytes(c, mB), R: r2, S: s2},
		},
	}
	if err := w.Handle(ctx, marshal(t, b)); err != nil {
		t.Fatalf("Handle: %v", err)
	}
	_, status, recovered := keyState(t, b.Pubkey)
	if status != 2 {
		t.Fatalf("status = %d, want 2 (BROKEN, k==d wins over dup-nonce)", status)
	}
	if string(recovered) != string(fwBytes(c, d)) {
		t.Fatalf("recovered %x, want %x", recovered, fwBytes(c, d))
	}
	if got := recoveryClassesFor(t, b.Pubkey, "src"); len(got) != 2 || got[0] != 2 || got[1] != 3 {
		t.Fatalf("key_break_class = %v, want [2 3] (intra_key_reuse + k_eq_d)", got)
	}
}

func TestHandleRecoversKEqualDMidBundle(t *testing.T) {
	c := curve.Secp256k1
	w := newWorker(t, "src")
	ctx := context.Background()
	d := testScalar(c, 13001)
	mA, mk, mB := testScalar(c, 13004), testScalar(c, 13005), testScalar(c, 13006)
	r1, s1 := signECDSA(c, d, testScalar(c, 13002), mA)
	rk, sk := signECDSA(c, d, d, mk)
	r2, s2 := signECDSA(c, d, testScalar(c, 13003), mB)
	b := &v1.Bundle{
		Pubkey: c.SEC1Compress(c.ScalarMulGenerator(d)),
		Curve:  v1.Curve(c), Algo: v1.Algo_ALGO_ECDSA, Source: "src",
		Signatures: []*v1.Signature{
			{MsgHash: fwBytes(c, mA), R: r1, S: s1},
			{MsgHash: fwBytes(c, mk), R: rk, S: sk},
			{MsgHash: fwBytes(c, mB), R: r2, S: s2},
		},
	}
	if err := w.Handle(ctx, marshal(t, b)); err != nil {
		t.Fatalf("Handle: %v", err)
	}
	_, status, recovered := keyState(t, b.Pubkey)
	if status != 2 {
		t.Fatalf("status = %d, want 2 (BROKEN)", status)
	}
	if string(recovered) != string(fwBytes(c, d)) {
		t.Fatalf("recovered %x, want %x", recovered, fwBytes(c, d))
	}
	got := replayPairsFor(t, b.Pubkey, "src")
	if len(got) != 1 {
		t.Fatalf("replay pairs = %d, want 1 (the single k==d signature)", len(got))
	}
	if string(got[0][0]) != string(rk) || string(got[0][1]) != string(fwBytes(c, mk)) {
		t.Fatalf("recovery provenance = (r=%x h=%x), want the k==d signature (r=%x h=%x)",
			got[0][0], got[0][1], rk, fwBytes(c, mk))
	}
}

func TestHandleFailsLoudOnUndecodablePubkey(t *testing.T) {
	c := curve.Secp256k1
	w := newWorker(t, "src")
	ctx := context.Background()
	d := testScalar(c, 13201)
	mk := testScalar(c, 13203)
	r, s := signECDSA(c, d, testScalar(c, 13202), mk)
	b := &v1.Bundle{
		Pubkey: fwBytes(c, d),
		Curve:  v1.Curve(c), Algo: v1.Algo_ALGO_ECDSA, Source: "src",
		Signatures: []*v1.Signature{{MsgHash: fwBytes(c, mk), R: r, S: s}},
	}
	if err := w.Handle(ctx, marshal(t, b)); err == nil {
		t.Fatal("Handle accepted an undecodable pubkey, want a loud error")
	}
}

func TestHandleDefersCrossSubmissionDupNonceToReuseWorker(t *testing.T) {
	w := newWorker(t, "src")
	ctx := context.Background()
	c := curve.Secp256k1
	d := testScalar(c, 6001)
	k := testScalar(c, 6002)
	full := dupNonceBundle(c, "src", d, k, testScalar(c, 6003), testScalar(c, 6004))
	sharedR := full.Signatures[0].R

	first := &v1.Bundle{Pubkey: full.Pubkey, Curve: full.Curve, Algo: full.Algo, Source: "src",
		Signatures: full.Signatures[:1]}
	second := &v1.Bundle{Pubkey: full.Pubkey, Curve: full.Curve, Algo: full.Algo, Source: "src",
		Signatures: full.Signatures[1:]}
	if err := w.Handle(ctx, marshal(t, first)); err != nil {
		t.Fatalf("Handle first: %v", err)
	}
	if err := w.Handle(ctx, marshal(t, second)); err != nil {
		t.Fatalf("Handle second: %v", err)
	}
	if _, status, _ := keyState(t, full.Pubkey); status != 1 {
		t.Fatalf("after second bundle status = %d, want 1 (ACTIVE; recovery deferred to the reuse worker)", status)
	}
	var pending int
	if err := pool.QueryRow(ctx,
		"SELECT count(*) FROM bn.pending_reuse WHERE r = $1", sharedR).Scan(&pending); err != nil {
		t.Fatalf("count pending_reuse: %v", err)
	}
	if pending != 1 {
		t.Fatalf("pending_reuse rows for the shared r = %d, want 1 (cross-bundle collision enqueued)", pending)
	}
}

func TestHandleReDeliveryIdempotent(t *testing.T) {
	c := curve.Secp256k1
	w := newWorker(t, "src")
	ctx := context.Background()
	seedParam(t, v1.Curve_CURVE_SECP256K1, v1.Algo_ALGO_ECDSA, 2)
	pubkey := testPubkey(c, 7001)
	b := &v1.Bundle{Pubkey: pubkey, Curve: v1.Curve_CURVE_SECP256K1, Algo: v1.Algo_ALGO_ECDSA, Source: "src",
		Signatures: []*v1.Signature{testSig(c, 7001, 7002, 7003), testSig(c, 7001, 7004, 7005)}}
	body := marshal(t, b)
	for i := 0; i < 3; i++ {
		if err := w.Handle(ctx, body); err != nil {
			t.Fatalf("Handle #%d: %v", i, err)
		}
	}
	if count, _, _ := keyState(t, pubkey); count != 2 {
		t.Fatalf("signature_count = %d, want 2", count)
	}
	if n := jobsForPubkey(driveDispatch(t), pubkey); n != 1 {
		t.Fatalf("published jobs = %d, want 1 (no re-emit)", n)
	}
}

func TestHandleRedeliveryIsTransactionallyIdempotent(t *testing.T) {
	c := curve.Secp256k1
	w := newWorker(t, "src")
	ctx := context.Background()
	seedParam(t, v1.Curve_CURVE_SECP256K1, v1.Algo_ALGO_ECDSA, 2)
	pubkey := testPubkey(c, 8001)
	b := &v1.Bundle{Pubkey: pubkey, Curve: v1.Curve_CURVE_SECP256K1, Algo: v1.Algo_ALGO_ECDSA, Source: "src",
		Signatures: []*v1.Signature{testSig(c, 8001, 8002, 8003), testSig(c, 8001, 8004, 8005)}}
	body := marshal(t, b)

	if err := w.Handle(ctx, body); err != nil {
		t.Fatalf("Handle first: %v", err)
	}
	if count, _, _ := keyState(t, pubkey); count != 2 {
		t.Fatalf("after first delivery signature_count = %d, want 2", count)
	}
	if n := jobsForPubkey(driveDispatch(t), pubkey); n != 1 {
		t.Fatalf("after first delivery published jobs = %d, want 1", n)
	}

	if err := w.Handle(ctx, body); err != nil {
		t.Fatalf("Handle redelivery: %v", err)
	}
	if count, _, _ := keyState(t, pubkey); count != 2 {
		t.Fatalf("after redelivery signature_count = %d, want 2 (delta 0, unchanged)", count)
	}
	if n := jobsForPubkey(driveDispatch(t), pubkey); n != 0 {
		t.Fatalf("after redelivery published jobs = %d, want 0 (no re-emit)", n)
	}
}

func TestHandleIgnoresCoincidentalCollision(t *testing.T) {
	w := newWorker(t, "src")
	ctx := context.Background()
	c := curve.Secp256k1
	d := testScalar(c, 9001)
	k := testScalar(c, 9002)
	r1, s1 := signECDSA(c, d, k, testScalar(c, 9003))
	bogusS := make([]byte, len(s1))
	copy(bogusS, s1)
	bogusS[len(bogusS)-1] ^= 0xFF
	b := &v1.Bundle{
		Pubkey: c.SEC1Compress(c.ScalarMulGenerator(d)),
		Curve:  v1.Curve_CURVE_SECP256K1, Algo: v1.Algo_ALGO_ECDSA, Source: "src",
		Signatures: []*v1.Signature{
			{MsgHash: fwBytes(c, testScalar(c, 9003)), R: r1, S: s1},
			{MsgHash: fwBytes(c, testScalar(c, 9004)), R: r1, S: bogusS},
		},
	}
	if err := w.Handle(ctx, marshal(t, b)); err != nil {
		t.Fatalf("Handle: %v", err)
	}
	if _, status, recovered := keyState(t, b.Pubkey); status != 1 || recovered != nil {
		t.Fatalf("status=%d recovered=%x, want ACTIVE with no key", status, recovered)
	}
}

func TestHandleBundlesCrossedThresholds(t *testing.T) {
	c := curve.Secp256k1
	w := newWorker(t, "src")
	ctx := context.Background()
	seedGridColumn(t, 12, 2, 10)
	seedGridColumn(t, 10, 6, 10)
	seedGridColumn(t, 8, 10, 10)
	const dSeed uint64 = 10000
	pubkey := testPubkey(c, dSeed)
	sigs := make([]*v1.Signature, 10)
	for i := range sigs {
		sigs[i] = testSig(c, dSeed, uint64(10100+i), uint64(10200+i))
	}
	b := &v1.Bundle{Pubkey: pubkey, Curve: v1.Curve_CURVE_SECP256K1, Algo: v1.Algo_ALGO_ECDSA, Source: "src", Signatures: sigs}
	if err := w.Handle(ctx, marshal(t, b)); err != nil {
		t.Fatalf("Handle: %v", err)
	}
	if count, _, _ := keyState(t, pubkey); count != 10 {
		t.Fatalf("signature_count = %d, want 10", count)
	}
	jobs := driveDispatch(t)
	if n := jobsForPubkey(jobs, pubkey); n != 1 {
		t.Fatalf("published jobs = %d, want 1 (the three rungs' cells bundle into one shared-pool job)", n)
	}
	if got := jobParamBiasSizes(jobs, pubkey); !equalInts(got, []int{8, 10, 12}) {
		t.Fatalf("scheduled bias_sizes = %v, want [8 10 12] (one per breakover rung)", got)
	}
	wantCount := map[int32]int32{12: 2, 10: 6, 8: 10}
	for _, job := range jobs {
		if !bytes.Equal(job.Pubkey, pubkey) {
			continue
		}
		for _, p := range job.Params {
			if got, want := p.SignatureCount, wantCount[p.BiasSize]; got != want {
				t.Errorf("bias %d scheduled at count %d, want breakover %d", p.BiasSize, got, want)
			}
		}
	}
}

func TestHandleConcurrentSamePubkey(t *testing.T) {
	c := curve.Secp256k1
	w := newWorker(t, "src")
	ctx := context.Background()
	seedGridColumn(t, 20, 2, 5)
	seedGridColumn(t, 10, 5, 5)
	const dSeed uint64 = 11000
	pubkey := testPubkey(c, dSeed)

	const n = 5
	var wg sync.WaitGroup
	errs := make([]error, n)
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			b := &v1.Bundle{Pubkey: pubkey, Curve: v1.Curve_CURVE_SECP256K1, Algo: v1.Algo_ALGO_ECDSA, Source: "src",
				Signatures: []*v1.Signature{testSig(c, dSeed, uint64(11100+i), uint64(11200+i))}}
			errs[i] = w.Handle(ctx, marshal(t, b))
		}(i)
	}
	wg.Wait()
	for i, err := range errs {
		if err != nil {
			t.Fatalf("Handle goroutine %d: %v", i, err)
		}
	}
	if count, _, _ := keyState(t, pubkey); count != n {
		t.Fatalf("signature_count = %d, want %d", count, n)
	}
	jobs := driveDispatch(t)
	got := jobWindowBiasSizes(t, jobs, pubkey)
	if !equalInts(got, []int{10, 20, 20, 20, 20}) {
		t.Fatalf("scheduled window bias_sizes = %v, want [10 20 20 20 20] (bias-20's 4 trailing windows + bias-10's 1, each once; %d jobs)",
			got, jobsForPubkey(jobs, pubkey))
	}
}

func equalInts(a, b []int) bool {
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
