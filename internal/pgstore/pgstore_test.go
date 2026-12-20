package pgstore_test

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"os"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
	"google.golang.org/protobuf/proto"

	"bn/internal/dbtest"
	"bn/internal/dispatch"
	pgmig "bn/internal/migrations/pg"
	"bn/internal/params"
	"bn/internal/pgstore"
	"bn/internal/registry"
	"bn/internal/testsig"
	v1 "bn/schemas/gen/go/biased_nonces/v1"
)

var pool *pgxpool.Pool

var testRegistry *registry.Registry

func newBareStore() *pgstore.Store {
	s := pgstore.New(pool)
	s.UseNonceRegistry(testRegistry)
	return s
}

func seedSmallNonce(t *testing.T, curve int16, r []byte, k int64) {
	t.Helper()
	if err := testRegistry.SeedSmallNonces([]registry.SmallNoncePoint{{Curve: curve, R: r, K: k}}); err != nil {
		t.Fatalf("seed small-nonce point: %v", err)
	}
}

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
	if err := pgmig.Up(ctx, url); err != nil {
		fmt.Fprintln(os.Stderr, "migrate up:", err)
		return 1
	}
	p, err := pgxpool.New(ctx, url)
	if err != nil {
		fmt.Fprintln(os.Stderr, "open pool:", err)
		return 1
	}
	defer p.Close()
	pool = p

	regDir, err := os.MkdirTemp("", "bn-registry-test")
	if err != nil {
		fmt.Fprintln(os.Stderr, "registry tempdir:", err)
		return 1
	}
	defer os.RemoveAll(regDir)
	reg, err := registry.Open(regDir)
	if err != nil {
		fmt.Fprintln(os.Stderr, "open test registry:", err)
		return 1
	}
	defer reg.Close()
	testRegistry = reg

	return m.Run()
}

func reset(t *testing.T) {
	t.Helper()
	if err := testRegistry.DeleteAll(); err != nil {
		t.Fatalf("reset nonce registry: %v", err)
	}
	for _, tbl := range []string{"bn.attack_targeting", "bn.attack_targeting_log", "bn.schedule_coverage", "bn.schedule_cursor", "bn.pending_schedule", "bn.key_break_class", "bn.keys", "bn.source_stats", "bn.attack_params", "bn.pending_reuse", "bn.cross_key_member", "bn.nonce_reuse_members", "bn.nonce_reuse"} {
		if _, err := pool.Exec(context.Background(), "DELETE FROM "+tbl); err != nil {
			t.Fatalf("reset %s: %v", tbl, err)
		}
	}
	resetCapturedJobs()
	if _, err := pool.Exec(context.Background(),
		"DELETE FROM bn.sources WHERE source NOT LIKE '@%'"); err != nil {
		t.Fatalf("reset bn.sources: %v", err)
	}
	registerSource(t, testSource, false)
	registerSource(t, "ethereum", false)
	registerSource(t, "gnosis", false)
}

func newStore(t *testing.T) *pgstore.Store {
	t.Helper()
	if _, err := pool.Exec(context.Background(), `
		INSERT INTO bn.attack_targeting (source, bias_type, position, enabled, window_mode)
		SELECT s.source, bt.v, p.v, true, 'slide'
		FROM bn.sources s
		CROSS JOIN (VALUES ('zero'),('common')) AS bt(v)
		CROSS JOIN (VALUES ('prefix'),('suffix'),('offset')) AS p(v)
		WHERE s.source <> '@pooled'
		ON CONFLICT (source, bias_type, position) DO UPDATE SET enabled=true, window_mode='slide'`); err != nil {
		t.Fatalf("newStore enable-all targeting: %v", err)
	}
	s := newBareStore()
	if err := s.RefreshTargeting(context.Background()); err != nil {
		t.Fatalf("newStore refresh targeting: %v", err)
	}
	return s
}

func registerSource(t *testing.T, source string, normalized bool) {
	t.Helper()
	if _, err := pool.Exec(context.Background(),
		`INSERT INTO bn.sources (source, normalized) VALUES ($1,$2)
		 ON CONFLICT (source) DO UPDATE SET normalized=EXCLUDED.normalized`,
		source, normalized); err != nil {
		t.Fatalf("registerSource %q: %v", source, err)
	}
}

func paramKey(biasType, biasPosition int16, biasSize, signatureCount int, normalized bool) string {
	return fmt.Sprintf("bt=%d/bp=%d/bs=%d/sc=%d/norm=%t",
		biasType, biasPosition, biasSize, signatureCount, normalized)
}

func protoParamKey(p *v1.AttackParam) string {
	return paramKey(int16(p.BiasType), int16(p.BiasPosition), int(p.BiasSize),
		int(p.SignatureCount), p.Normalized)
}

func jobParamIDs(job *v1.AttackJob) []string {
	ids := make([]string, len(job.Params))
	for i, p := range job.Params {
		ids[i] = protoParamKey(p)
	}
	return ids
}

const testSource = "test"

func seedParam(t *testing.T, curve v1.Curve, algo v1.Algo, sigCount int) string {
	t.Helper()
	return seedParamNorm(t, curve, algo, sigCount, false)
}

func seedParamNorm(t *testing.T, curve v1.Curve, algo v1.Algo, sigCount int, normalized bool) string {
	t.Helper()
	if _, err := pool.Exec(context.Background(), `
		INSERT INTO bn.attack_params
		  (curve, algo, bias_type, bias_position, bias_size, signature_count,
		   reduction, eliminate_alpha, normalized)
		VALUES ($1,$2,1,1,128,$3,'flatter',true,$4)`,
		int16(curve), int16(algo), sigCount, normalized); err != nil {
		t.Fatalf("seedParamNorm: %v", err)
	}
	return paramKey(1, 1, 128, sigCount, normalized)
}

func seedCommonParam(t *testing.T, curve v1.Curve, algo v1.Algo, sigCount int) string {
	t.Helper()
	if _, err := pool.Exec(context.Background(), `
		INSERT INTO bn.attack_params
		  (curve, algo, bias_type, bias_position, bias_size, signature_count,
		   reduction, eliminate_alpha, normalized)
		VALUES ($1,$2,2,1,128,$3,'flatter',true,false)`,
		int16(curve), int16(algo), sigCount); err != nil {
		t.Fatalf("seedCommonParam: %v", err)
	}
	return paramKey(2, 1, 128, sigCount, false)
}

func seedOffsetParam(t *testing.T, curve v1.Curve, algo v1.Algo, biasType, offset, sigCount int) string {
	t.Helper()
	if _, err := pool.Exec(context.Background(), `
		INSERT INTO bn.attack_params
		  (curve, algo, bias_type, bias_position, bias_size, signature_count,
		   reduction, eliminate_alpha, normalized)
		VALUES ($1,$2,$3,$4,128,$5,'flatter',false,false)`,
		int16(curve), int16(algo), int16(biasType), int16(1000+offset), sigCount); err != nil {
		t.Fatalf("seedOffsetParam: %v", err)
	}
	return paramKey(int16(biasType), int16(1000+offset), 128, sigCount, false)
}

func seedGridParam(t *testing.T, biasSize, sigCount int) string {
	t.Helper()
	if _, err := pool.Exec(context.Background(), `
		INSERT INTO bn.attack_params
		  (curve, algo, bias_type, bias_position, bias_size, signature_count,
		   reduction, eliminate_alpha, normalized)
		VALUES (1,1,1,1,$1,$2,'flatter',true,false)`,
		biasSize, sigCount); err != nil {
		t.Fatalf("seedGridParam(bias %d, count %d): %v", biasSize, sigCount, err)
	}
	return paramKey(1, 1, biasSize, sigCount, false)
}

func seedGridColumn(t *testing.T, biasSize, breakover, cap int) map[int]string {
	t.Helper()
	ids := make(map[int]string, cap-breakover+1)
	for c := breakover; c <= cap; c++ {
		ids[c] = seedGridParam(t, biasSize, c)
	}
	return ids
}

func seedCommonGridParam(t *testing.T, biasSize, sigCount int) string {
	t.Helper()
	if _, err := pool.Exec(context.Background(), `
		INSERT INTO bn.attack_params
		  (curve, algo, bias_type, bias_position, bias_size, signature_count,
		   reduction, eliminate_alpha, normalized)
		VALUES (1,1,2,1,$1,$2,'flatter',true,false)`,
		biasSize, sigCount); err != nil {
		t.Fatalf("seedCommonGridParam(bias %d, count %d): %v", biasSize, sigCount, err)
	}
	return paramKey(2, 1, biasSize, sigCount, false)
}

func seedCommonGridColumn(t *testing.T, biasSize, breakover, cap int) map[int]string {
	t.Helper()
	ids := make(map[int]string, cap-breakover+1)
	for c := breakover; c <= cap; c++ {
		ids[c] = seedCommonGridParam(t, biasSize, c)
	}
	return ids
}

func realECDSASigs(t *testing.T, n int) []pgstore.SigInsert {
	t.Helper()
	sigs := testsig.ECDSA(t, n)
	out := make([]pgstore.SigInsert, n)
	for i, sig := range sigs {
		out[i] = pgstore.SigInsert{R: sig.R, S: sig.S, MsgHash: sig.MsgHash, IngestSeq: atomicAddSigSeq()}
	}
	return out
}

func schnorrSigs(t *testing.T, n int) []pgstore.SigInsert {
	t.Helper()
	sigs := testsig.Schnorr(t, n)
	out := make([]pgstore.SigInsert, n)
	for i, sig := range sigs {
		out[i] = pgstore.SigInsert{R: sig.R, S: sig.S, MsgHash: sig.MsgHash, IngestSeq: atomicAddSigSeq()}
	}
	return out
}

var sigSeq int64

func atomicAddSigSeq() int64 {
	sigSeq++
	return sigSeq
}

func keyIDOf(t *testing.T, s *pgstore.Store, pubkey []byte) int64 {
	t.Helper()
	id, err := s.GetOrCreateKeyID(context.Background(), pubkey, v1.Curve_CURVE_SECP256K1, v1.Algo_ALGO_ECDSA)
	if err != nil {
		t.Fatalf("keyIDOf %x: %v", pubkey, err)
	}
	return id
}

func seedSourceSigs(t *testing.T, keyID int64, source string, n int) []pgstore.SigInsert {
	t.Helper()
	sigs := realECDSASigs(t, n)
	for _, sig := range sigs {
		if _, err := pool.Exec(context.Background(), `
			INSERT INTO bn.signatures (key_id, r, s, msg_hash, source, ingest_seq)
			VALUES ($1,$2,$3,$4,$5,$6)`,
			keyID, sig.R, sig.S, sig.MsgHash, source, sig.IngestSeq); err != nil {
			t.Fatalf("seedSourceSigs: %v", err)
		}
	}
	return sigs
}

func applyDelta(t *testing.T, s *pgstore.Store, u pgstore.IngestUpdate, newSigs int) (pgstore.ScheduleCrossings, bool, error) {
	t.Helper()
	u.KeyID = keyIDOf(t, s, u.Pubkey)
	u.Sigs = realECDSASigs(t, newSigs)
	if err := pool.QueryRow(context.Background(),
		`SELECT normalized FROM bn.sources WHERE source=$1`, u.Source).Scan(&u.Normalized); err != nil {
		t.Fatalf("applyDelta: resolve normalized for source %q: %v", u.Source, err)
	}
	recoveredNow, err := s.ApplyIngest(context.Background(), u)
	if err != nil {
		return nil, recoveredNow, err
	}
	return driveDispatch(t, s), recoveredNow, nil
}

func ingestAndDrain(t *testing.T, s *pgstore.Store, ctx context.Context, u pgstore.IngestUpdate) (pgstore.ScheduleCrossings, bool, error) {
	t.Helper()
	recoveredNow, err := s.ApplyIngest(ctx, u)
	if err != nil {
		return nil, recoveredNow, err
	}
	return driveDispatch(t, s), recoveredNow, nil
}

var (
	capturedMu   sync.Mutex
	capturedJobs []*v1.AttackJob
)

func resetCapturedJobs() {
	capturedMu.Lock()
	defer capturedMu.Unlock()
	capturedJobs = nil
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

func driveDispatch(t *testing.T, s *pgstore.Store) pgstore.ScheduleCrossings {
	t.Helper()
	if _, err := s.BackfillDispatchCursor(context.Background(), 0, 1<<62); err != nil {
		t.Fatalf("driveDispatch reconcile dispatch cursor: %v", err)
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
		slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatalf("driveDispatch NewWorker: %v", err)
	}
	crossings, err := w.Sweep(context.Background())
	if err != nil {
		t.Fatalf("driveDispatch Sweep: %v", err)
	}
	capturedMu.Lock()
	defer capturedMu.Unlock()
	for _, b := range bodies {
		var batch v1.AttackJobBatch
		if err := proto.Unmarshal(b, &batch); err != nil {
			t.Fatalf("driveDispatch decode published batch: %v", err)
		}
		capturedJobs = append(capturedJobs, batch.Jobs...)
	}
	return crossings
}

func dispatchedJobs(t *testing.T, pubkey []byte) []*v1.AttackJob {
	t.Helper()
	capturedMu.Lock()
	defer capturedMu.Unlock()
	var jobs []*v1.AttackJob
	for _, j := range capturedJobs {
		if bytes.Equal(j.Pubkey, pubkey) {
			jobs = append(jobs, j)
		}
	}
	return jobs
}

type dispatchedWindowRow struct {
	source        string
	paramIDs      []string
	fetchCount    int
	windowEndSeqs []int64
}

func dispatchedWindowRows(t *testing.T, pubkey []byte) []dispatchedWindowRow {
	t.Helper()
	seqByContent := sigSeqByContent(t, pubkey)
	var out []dispatchedWindowRow
	for _, j := range dispatchedJobs(t, pubkey) {
		for _, p := range j.Params {
			if len(p.WindowOffsets) == 0 {
				t.Fatalf("dispatchedWindowRows: job for pubkey %x carries a param with no window plan (not windowed)", pubkey)
			}
			n := int(p.SignatureCount)
			wr := dispatchedWindowRow{source: j.Source, paramIDs: []string{protoParamKey(p)}, fetchCount: n}
			for _, off := range p.WindowOffsets {
				end := int(off) + n - 1
				if end >= len(j.Signatures) {
					t.Fatalf("dispatchedWindowRows: window end offset %d out of range (%d embedded sigs)", end, len(j.Signatures))
				}
				es := j.Signatures[end]
				seq, ok := seqByContent[string(es.R)+"|"+string(es.S)+"|"+string(es.MsgHash)]
				if !ok {
					t.Fatalf("dispatchedWindowRows: embedded window-end sig at offset %d not among seeded signatures", end)
				}
				wr.windowEndSeqs = append(wr.windowEndSeqs, seq)
			}
			out = append(out, wr)
		}
	}
	return out
}

func sigSeqByContent(t *testing.T, pubkey []byte) map[string]int64 {
	t.Helper()
	rows, err := pool.Query(context.Background(),
		`SELECT sig.r, sig.s, sig.msg_hash, sig.ingest_seq
		   FROM bn.signatures sig JOIN bn.pubkeys pk ON pk.key_id = sig.key_id
		  WHERE pk.pubkey = $1`, pubkey)
	if err != nil {
		t.Fatalf("sigSeqByContent: %v", err)
	}
	defer rows.Close()
	m := map[string]int64{}
	for rows.Next() {
		var r, s, mh []byte
		var seq int64
		if err := rows.Scan(&r, &s, &mh, &seq); err != nil {
			t.Fatalf("sigSeqByContent scan: %v", err)
		}
		m[string(r)+"|"+string(s)+"|"+string(mh)] = seq
	}
	if err := rows.Err(); err != nil {
		t.Fatalf("sigSeqByContent iterate: %v", err)
	}
	return m
}

func scheduledParamIDs(t *testing.T, pubkey []byte) map[string]bool {
	t.Helper()
	out := map[string]bool{}
	for _, r := range dispatchedWindowRows(t, pubkey) {
		for _, id := range r.paramIDs {
			out[id] = true
		}
	}
	return out
}

func crossingsTotal(c pgstore.ScheduleCrossings) int {
	n := 0
	for _, v := range c {
		n += v
	}
	return n
}

func scheduledParamsByKey(t *testing.T, pubkey []byte) map[string]*v1.AttackParam {
	t.Helper()
	out := map[string]*v1.AttackParam{}
	for _, j := range dispatchedJobs(t, pubkey) {
		for _, p := range j.Params {
			out[protoParamKey(p)] = p
		}
	}
	return out
}

func keyRow(t *testing.T, pubkey []byte) (count int64, watermark int32, status int16, recovered []byte) {
	t.Helper()
	return keyRowFor(t, pubkey, testSource)
}

func keyRowFor(t *testing.T, pubkey []byte, source string) (count int64, watermark int32, status int16, recovered []byte) {
	t.Helper()
	err := pool.QueryRow(context.Background(),
		"SELECT signature_count, last_scheduled_signature_count, status, recovered_private_key FROM bn.keys WHERE pubkey=$1 AND source=$2",
		pubkey, source).Scan(&count, &watermark, &status, &recovered)
	if err != nil {
		t.Fatalf("keyRowFor %s: %v", source, err)
	}
	return
}

func TestApplyIngestActivatesPooledOnSecondSource(t *testing.T) {
	reset(t)
	s := newStore(t)
	ctx := context.Background()
	pubkey := []byte("pubkey-multi-source")

	keyID := keyIDOf(t, s, pubkey)
	seedSourceSigs(t, keyID, "ethereum", 5)
	if _, err := pool.Exec(ctx,
		`INSERT INTO bn.keys (pubkey, source, curve, algo, signature_count, last_scheduled_signature_count, status)
		 VALUES ($1,'ethereum',1,1,5,5,1)`, pubkey); err != nil {
		t.Fatalf("seed ethereum row: %v", err)
	}
	col12 := seedGridColumn(t, 12, 3, 7)
	col10 := seedGridColumn(t, 10, 5, 7)
	col8 := seedGridColumn(t, 8, 7, 7)

	crossings, _, err := ingestAndDrain(t, s, ctx, pgstore.IngestUpdate{
		Pubkey: pubkey,
		KeyID:  keyID,
		Source: "gnosis",
		Curve:  v1.Curve_CURVE_SECP256K1,
		Algo:   v1.Algo_ALGO_ECDSA,
		Sigs:   realECDSASigs(t, 3),
	})
	if err != nil {
		t.Fatalf("ApplyIngest: %v", err)
	}

	if crossings["zero_prefix"] != 4 {
		t.Fatalf("newly-crossed = %v, want zero_prefix:4 (gnosis bias12 + @pooled biases 12/10/8)", crossings)
	}

	pCount, pWatermark, _, _ := keyRowFor(t, pubkey, "@pooled")
	if pCount != 8 || pWatermark != 8 {
		t.Fatalf("@pooled row = count %d, watermark %d, want 8/8", pCount, pWatermark)
	}

	gCount, gWatermark, gStatus, _ := keyRowFor(t, pubkey, "gnosis")
	if gCount != 3 || gWatermark != 3 || gStatus != 1 {
		t.Fatalf("gnosis row = count %d, watermark %d, status %d, want 3/3/1", gCount, gWatermark, gStatus)
	}

	eCount, eWatermark, _, _ := keyRowFor(t, pubkey, "ethereum")
	if eCount != 5 || eWatermark != 5 {
		t.Fatalf("ethereum row perturbed = %d/%d, want 5/5", eCount, eWatermark)
	}

	rows := dispatchedWindowRows(t, pubkey)
	pooledWindows := map[string]int{}
	gnosisRows := 0
	for _, r := range rows {
		if len(r.windowEndSeqs) == 0 {
			t.Fatalf("outbox row for source %q is not windowed (window_end_seqs empty); every axis must be windowed", r.source)
		}
		switch r.source {
		case "gnosis":
			gnosisRows++
			if r.paramIDs[0] != col12[3] {
				t.Errorf("gnosis windowed row param = %s, want %s (bias 12 @ N=3)", r.paramIDs[0], col12[3])
			}
			if len(r.windowEndSeqs) != 1 {
				t.Errorf("gnosis windows = %d, want 1 (N=3 over its own 3 sigs)", len(r.windowEndSeqs))
			}
		case "@pooled":
			pooledWindows[r.paramIDs[0]] = len(r.windowEndSeqs)
		default:
			t.Fatalf("unexpected outbox source %q", r.source)
		}
	}
	if gnosisRows != 1 {
		t.Errorf("gnosis windowed rows = %d, want 1", gnosisRows)
	}
	wantPooled := map[string]int{col12[3]: 6, col10[5]: 4, col8[7]: 2}
	if len(pooledWindows) != len(wantPooled) {
		t.Errorf("@pooled windowed rows = %v, want one per cell %v", pooledWindows, wantPooled)
	}
	for id, want := range wantPooled {
		if pooledWindows[id] != want {
			t.Errorf("@pooled cell %s windows = %d, want %d (slide over merged count 8)", id, pooledWindows[id], want)
		}
	}

	for _, j := range dispatchedJobs(t, pubkey) {
		for _, p := range j.Params {
			if !p.Centering || p.ReconcileOrientation {
				t.Errorf("job source %q param %s flags = (centering=%v, reconcile=%v), want (true, false)",
					j.Source, protoParamKey(p), p.Centering, p.ReconcileOrientation)
			}
		}
	}
}

func TestApplyIngestStampsPerSourceNormalization(t *testing.T) {
	reset(t)
	registerSource(t, "normsrc", true)
	s := newStore(t)
	rawID := seedParamNorm(t, v1.Curve_CURVE_SECP256K1, v1.Algo_ALGO_ECDSA, 5, false)
	normID := seedParamNorm(t, v1.Curve_CURVE_SECP256K1, v1.Algo_ALGO_ECDSA, 5, true)

	rawPub := []byte("pubkey-raw-stamp")
	if _, _, err := applyDelta(t, s, pgstore.IngestUpdate{
		Pubkey: rawPub, Source: testSource, Curve: v1.Curve_CURVE_SECP256K1, Algo: v1.Algo_ALGO_ECDSA,
	}, 5); err != nil {
		t.Fatalf("ApplyIngest raw: %v", err)
	}
	rawJobs := dispatchedJobs(t, rawPub)
	if len(rawJobs) != 1 || len(rawJobs[0].Params) != 1 {
		t.Fatalf("raw source: jobs=%v, want one job with one param", rawJobs)
	}
	if p := rawJobs[0].Params[0]; protoParamKey(p) != rawID || !p.Centering || p.ReconcileOrientation {
		t.Errorf("raw param = %+v, want id=%s centering=true reconcile=false", p, rawID)
	}

	normPub := []byte("pubkey-norm-stamp")
	if _, _, err := applyDelta(t, s, pgstore.IngestUpdate{
		Pubkey: normPub, Source: "normsrc", Curve: v1.Curve_CURVE_SECP256K1, Algo: v1.Algo_ALGO_ECDSA,
	}, 5); err != nil {
		t.Fatalf("ApplyIngest normalized: %v", err)
	}
	normJobs := dispatchedJobs(t, normPub)
	if len(normJobs) != 1 || len(normJobs[0].Params) != 1 {
		t.Fatalf("normalized source: jobs=%v, want one job with one param", normJobs)
	}
	if p := normJobs[0].Params[0]; protoParamKey(p) != normID || p.Centering || p.ReconcileOrientation {
		t.Errorf("normalized param = %+v, want id=%s centering=false reconcile=false", p, normID)
	}
}

func TestApplyIngestPooledNormalizationIsPessimistic(t *testing.T) {
	reset(t)
	registerSource(t, "normchain", true)
	s := newStore(t)
	ctx := context.Background()
	pubkey := []byte("pubkey-pooled-pessimistic")

	keyID := keyIDOf(t, s, pubkey)
	seedSourceSigs(t, keyID, "ethereum", 5)
	if _, err := pool.Exec(ctx,
		`INSERT INTO bn.keys (pubkey, source, curve, algo, signature_count, last_scheduled_signature_count, status)
		 VALUES ($1,'ethereum',1,1,5,5,1)`, pubkey); err != nil {
		t.Fatalf("seed ethereum row: %v", err)
	}
	normID3 := seedParamNorm(t, v1.Curve_CURVE_SECP256K1, v1.Algo_ALGO_ECDSA, 3, true)
	normID5 := seedParamNorm(t, v1.Curve_CURVE_SECP256K1, v1.Algo_ALGO_ECDSA, 5, true)
	rawID3 := seedParamNorm(t, v1.Curve_CURVE_SECP256K1, v1.Algo_ALGO_ECDSA, 3, false)

	if _, _, err := ingestAndDrain(t, s, ctx, pgstore.IngestUpdate{
		Pubkey: pubkey, KeyID: keyID, Source: "normchain", Normalized: true, Curve: v1.Curve_CURVE_SECP256K1, Algo: v1.Algo_ALGO_ECDSA, Sigs: realECDSASigs(t, 3),
	}); err != nil {
		t.Fatalf("ApplyIngest: %v", err)
	}

	jobs := dispatchedJobs(t, pubkey)
	if len(jobs) == 0 {
		t.Fatal("expected jobs (normchain per-source + pooled crosses)")
	}
	normIDs := map[string]bool{normID3: true, normID5: true}
	for _, j := range jobs {
		for _, p := range j.Params {
			key := protoParamKey(p)
			if !normIDs[key] {
				t.Errorf("job source %q routed to %s, want a normalized zero row (bool_or)", j.Source, key)
			}
			if key == rawID3 {
				t.Errorf("job source %q routed to the raw row %s despite a normalized contributor", j.Source, rawID3)
			}
			if p.Centering || p.ReconcileOrientation {
				t.Errorf("normalized zero param %s flags = (centering=%v, reconcile=%v), want (false, false)",
					key, p.Centering, p.ReconcileOrientation)
			}
		}
	}
}

func TestApplyIngestRoutesJobToMatchingNormalizationRow(t *testing.T) {
	reset(t)
	registerSource(t, "normroute", true)
	s := newStore(t)
	ctx := context.Background()

	rawID := seedParamNorm(t, v1.Curve_CURVE_SECP256K1, v1.Algo_ALGO_ECDSA, 5, false)
	normID := seedParamNorm(t, v1.Curve_CURVE_SECP256K1, v1.Algo_ALGO_ECDSA, 5, true)

	rawPub := []byte("pubkey-route-raw")
	if _, _, err := applyDelta(t, s, pgstore.IngestUpdate{
		Pubkey: rawPub, Source: testSource, Curve: v1.Curve_CURVE_SECP256K1, Algo: v1.Algo_ALGO_ECDSA,
	}, 5); err != nil {
		t.Fatalf("ApplyIngest raw: %v", err)
	}
	rawJobs := dispatchedJobs(t, rawPub)
	if len(rawJobs) != 1 {
		t.Fatalf("raw source: %d jobs, want 1", len(rawJobs))
	}
	if got := jobParamIDs(rawJobs[0]); len(got) != 1 || got[0] != rawID {
		t.Errorf("raw job params_ids = %v, want [%s] (raw row)", got, rawID)
	}
	if p := rawJobs[0].Params[0]; !p.Centering {
		t.Errorf("raw zero param centering = %v, want true", p.Centering)
	}

	normPub := []byte("pubkey-route-norm")
	if _, _, err := applyDelta(t, s, pgstore.IngestUpdate{
		Pubkey: normPub, Source: "normroute", Curve: v1.Curve_CURVE_SECP256K1, Algo: v1.Algo_ALGO_ECDSA,
	}, 5); err != nil {
		t.Fatalf("ApplyIngest normalized: %v", err)
	}
	normJobs := dispatchedJobs(t, normPub)
	if len(normJobs) != 1 {
		t.Fatalf("normalized source: %d jobs, want 1", len(normJobs))
	}
	if got := jobParamIDs(normJobs[0]); len(got) != 1 || got[0] != normID {
		t.Errorf("normalized job params_ids = %v, want [%s] (normalized row)", got, normID)
	}
	if p := normJobs[0].Params[0]; p.Centering {
		t.Errorf("normalized zero param centering = %v, want false", p.Centering)
	}

	poolPub := []byte("pubkey-route-pool")
	poolKeyID := keyIDOf(t, s, poolPub)
	seedSourceSigs(t, poolKeyID, "ethereum", 5)
	if _, err := pool.Exec(ctx,
		`INSERT INTO bn.keys (pubkey, source, curve, algo, signature_count, last_scheduled_signature_count, status)
		 VALUES ($1,'ethereum',1,1,5,5,1)`, poolPub); err != nil {
		t.Fatalf("seed ethereum row: %v", err)
	}
	if _, _, err := ingestAndDrain(t, s, ctx, pgstore.IngestUpdate{
		Pubkey: poolPub, KeyID: poolKeyID, Source: "normroute", Normalized: true, Curve: v1.Curve_CURVE_SECP256K1, Algo: v1.Algo_ALGO_ECDSA, Sigs: realECDSASigs(t, 5),
	}); err != nil {
		t.Fatalf("ApplyIngest pooled: %v", err)
	}
	var pooledParams []string
	for _, j := range dispatchedJobs(t, poolPub) {
		if j.Source == "@pooled" {
			pooledParams = append(pooledParams, jobParamIDs(j)...)
		}
	}
	if len(pooledParams) != 1 || pooledParams[0] != normID {
		t.Errorf("@pooled params_ids = %v, want [%s] (normalized row)", pooledParams, normID)
	}
}

func TestApplyIngestCommonRowFlagsBySourceOrientation(t *testing.T) {
	reset(t)
	registerSource(t, "normcommon", true)
	s := newStore(t)
	commonID := seedCommonParam(t, v1.Curve_CURVE_SECP256K1, v1.Algo_ALGO_ECDSA, 5)

	normPub := []byte("pubkey-common-norm")
	if _, _, err := applyDelta(t, s, pgstore.IngestUpdate{
		Pubkey: normPub, Source: "normcommon", Curve: v1.Curve_CURVE_SECP256K1, Algo: v1.Algo_ALGO_ECDSA,
	}, 5); err != nil {
		t.Fatalf("ApplyIngest normalized common: %v", err)
	}
	normJobs := dispatchedJobs(t, normPub)
	if len(normJobs) != 1 || len(normJobs[0].Params) != 1 {
		t.Fatalf("normalized common: jobs=%v, want one job with one param", normJobs)
	}
	if p := normJobs[0].Params[0]; protoParamKey(p) != commonID || p.Centering || !p.ReconcileOrientation {
		t.Errorf("normalized common param = %+v, want id=%s centering=false reconcile=true", p, commonID)
	}

	rawPub := []byte("pubkey-common-raw")
	if _, _, err := applyDelta(t, s, pgstore.IngestUpdate{
		Pubkey: rawPub, Source: testSource, Curve: v1.Curve_CURVE_SECP256K1, Algo: v1.Algo_ALGO_ECDSA,
	}, 5); err != nil {
		t.Fatalf("ApplyIngest raw common: %v", err)
	}
	rawJobs := dispatchedJobs(t, rawPub)
	if len(rawJobs) != 1 || len(rawJobs[0].Params) != 1 {
		t.Fatalf("raw common: jobs=%v, want one job with one param", rawJobs)
	}
	if p := rawJobs[0].Params[0]; protoParamKey(p) != commonID || p.Centering || p.ReconcileOrientation {
		t.Errorf("raw common param = %+v, want id=%s centering=false reconcile=false", p, commonID)
	}
}

func TestApplyIngestAdvancesPooledOnSubsequentMultiSource(t *testing.T) {
	reset(t)
	s := newStore(t)
	ctx := context.Background()
	pubkey := []byte("pubkey-ongoing-multi")

	keyID := keyIDOf(t, s, pubkey)
	seedSourceSigs(t, keyID, "ethereum", 5)
	seedSourceSigs(t, keyID, "gnosis", 3)
	if _, err := pool.Exec(ctx,
		`INSERT INTO bn.keys (pubkey, source, curve, algo, signature_count, last_scheduled_signature_count, status) VALUES
		   ($1,'ethereum',1,1,5,5,1),
		   ($1,'gnosis',  1,1,3,3,1),
		   ($1,'@pooled', 1,1,8,8,1)`, pubkey); err != nil {
		t.Fatalf("seed multi-source state: %v", err)
	}
	col12 := seedGridColumn(t, 12, 5, 12)
	col10 := seedGridColumn(t, 10, 9, 12)
	seedGridColumn(t, 8, 12, 12)

	crossings, _, err := ingestAndDrain(t, s, ctx, pgstore.IngestUpdate{
		Pubkey: pubkey,
		KeyID:  keyID,
		Source: "gnosis",
		Curve:  v1.Curve_CURVE_SECP256K1,
		Algo:   v1.Algo_ALGO_ECDSA,
		Sigs:   realECDSASigs(t, 3),
	})
	if err != nil {
		t.Fatalf("ApplyIngest: %v", err)
	}

	if crossings["zero_prefix"] != 2 {
		t.Fatalf("newly-crossed = %v, want zero_prefix:2 (gnosis bias12 + @pooled bias10)", crossings)
	}
	bySource := map[string]map[string]bool{}
	for _, r := range dispatchedWindowRows(t, pubkey) {
		if bySource[r.source] == nil {
			bySource[r.source] = map[string]bool{}
		}
		for _, id := range r.paramIDs {
			bySource[r.source][id] = true
		}
	}
	if g := bySource["gnosis"]; len(g) != 1 || !g[col12[5]] {
		t.Fatalf("gnosis scheduled params = %v, want {%s} (bias 12 @ N=5)", g, col12[5])
	}
	if p := bySource["@pooled"]; !p[col10[9]] {
		t.Fatalf("@pooled scheduled params = %v, want to include %s (newly-feasible bias 10)", p, col10[9])
	}

	if count, wm, _, _ := keyRowFor(t, pubkey, "gnosis"); count != 6 || wm != 6 {
		t.Fatalf("gnosis row = %d/%d, want 6/6", count, wm)
	}
	if count, wm, _, _ := keyRowFor(t, pubkey, "@pooled"); count != 11 || wm != 11 {
		t.Fatalf("@pooled row = %d/%d, want 11/11", count, wm)
	}
	if count, wm, _, _ := keyRowFor(t, pubkey, "ethereum"); count != 5 || wm != 5 {
		t.Fatalf("ethereum row perturbed = %d/%d, want 5/5", count, wm)
	}
}

func TestApplyIngestRejectsPooledSentinelOnTheWire(t *testing.T) {
	reset(t)
	s := newStore(t)
	ctx := context.Background()
	_, _, err := ingestAndDrain(t, s, ctx, pgstore.IngestUpdate{
		Pubkey: []byte("any"),
		Source: "@pooled",
		Curve:  v1.Curve_CURVE_SECP256K1,
		Algo:   v1.Algo_ALGO_ECDSA,
	})
	if err == nil {
		t.Fatal("expected error on @pooled source, got nil")
	}
}

func TestApplyIngestSingleSourceStaysDormant(t *testing.T) {
	reset(t)
	s := newStore(t)
	ctx := context.Background()
	pubkey := []byte("pubkey-modal")
	keyID := keyIDOf(t, s, pubkey)
	seedParam(t, v1.Curve_CURVE_SECP256K1, v1.Algo_ALGO_ECDSA, 2)
	seedParam(t, v1.Curve_CURVE_SECP256K1, v1.Algo_ALGO_ECDSA, 5)

	for i, delta := range []int{2, 3, 5} {
		_, _, err := ingestAndDrain(t, s, ctx, pgstore.IngestUpdate{
			Pubkey: pubkey,
			KeyID:  keyID,
			Source: "ethereum",
			Curve:  v1.Curve_CURVE_SECP256K1,
			Algo:   v1.Algo_ALGO_ECDSA,
			Sigs:   realECDSASigs(t, delta),
		})
		if err != nil {
			t.Fatalf("ApplyIngest #%d: %v", i, err)
		}
	}

	var pooledExists bool
	if err := pool.QueryRow(ctx,
		`SELECT exists(SELECT 1 FROM bn.keys WHERE pubkey=$1 AND source='@pooled')`, pubkey).
		Scan(&pooledExists); err != nil {
		t.Fatalf("check pooled exists: %v", err)
	}
	if pooledExists {
		t.Fatal("@pooled row created on single-source key (must stay dormant)")
	}
}

func TestApplyIngestConfigModeSchedulesFromFormula(t *testing.T) {
	reset(t)
	cfg, err := params.LoadBytes([]byte(`{
	  "curves": { "SECP256K1": {
	    "reduction": "bkz", "reduction_params": {"block_size": 20},
	    "algos": {
	      "ECDSA": { "end": {
	        "zero_prefix": {"bias_loss": 2.0, "min_bias": 5}, "zero_suffix": {"bias_loss": 2.0, "min_bias": 5},
	        "common_prefix": {"bias_loss": 2.0, "min_bias": 5}, "common_suffix": {"bias_loss": 2.0, "min_bias": 5},
	        "zero_prefix_normalized": {"bias_loss": 2.0, "min_bias": 6}, "zero_suffix_normalized": {"bias_loss": 2.0, "min_bias": 6}
	      } },
	      "SCHNORR": { "end": {
	        "zero_prefix": {"bias_loss": 2.0, "min_bias": 5}, "zero_suffix": {"bias_loss": 2.0, "min_bias": 5},
	        "common_prefix": {"bias_loss": 2.0, "min_bias": 5}, "common_suffix": {"bias_loss": 2.0, "min_bias": 5},
	        "zero_prefix_normalized": {"bias_loss": 2.0, "min_bias": 6}, "zero_suffix_normalized": {"bias_loss": 2.0, "min_bias": 6}
	      } }
	    }
	  } }
	}`))
	if err != nil {
		t.Fatalf("load config: %v", err)
	}
	s := newStore(t)
	s.UseConfigScheduler(cfg)
	pubkey := []byte("pubkey-config-mode")

	if _, _, err := ingestAndDrain(t, s, context.Background(), pgstore.IngestUpdate{
		Pubkey: pubkey, KeyID: keyIDOf(t, s, pubkey), Source: testSource,
		Curve: v1.Curve_CURVE_SECP256K1, Algo: v1.Algo_ALGO_ECDSA, Sigs: realECDSASigs(t, 64),
	}); err != nil {
		t.Fatalf("ApplyIngest: %v", err)
	}
	byKey := scheduledParamsByKey(t, pubkey)
	if len(byKey) < 2 {
		t.Fatalf("got %d scheduled params, want several (collapsed frontier spreads biases across counts)", len(byKey))
	}
	var apRows int
	if err := pool.QueryRow(context.Background(), `SELECT count(*) FROM bn.attack_params`).Scan(&apRows); err != nil {
		t.Fatalf("count attack_params: %v", err)
	}
	if apRows != 0 {
		t.Fatalf("config mode created %d bn.attack_params rows, want 0 (tableless)", apRows)
	}

	zp6, ok := byKey[paramKey(1, 1, 6, 64, false)]
	if !ok {
		t.Fatalf("zero-prefix bias 6 not scheduled at its breakover 64")
	}
	if !zp6.EliminateAlpha || !zp6.Centering || zp6.ReconcileOrientation {
		t.Errorf("zero-prefix bias6 flags = elimAlpha %v centering %v reconcile %v; want true/true/false",
			zp6.EliminateAlpha, zp6.Centering, zp6.ReconcileOrientation)
	}
	if zp6.Reduction != "bkz" {
		t.Errorf("zero-prefix bias6 reduction = %q, want bkz", zp6.Reduction)
	}
	var rp struct {
		BlockSize int `json:"block_size"`
	}
	if err := json.Unmarshal([]byte(zp6.ReductionParams), &rp); err != nil || rp.BlockSize != 20 {
		t.Errorf("zero-prefix bias6 reduction_params = %q (parse err %v), want block_size 20", zp6.ReductionParams, err)
	}
	if _, ok := byKey[paramKey(1, 1, 5, 86, false)]; ok {
		t.Error("zero-prefix bias 5 (breakover 86) must not be feasible at count 64")
	}
	cp7, ok := byKey[paramKey(2, 1, 7, 53, false)]
	if !ok {
		t.Fatalf("common-prefix bias 7 not scheduled at its breakover 53")
	}
	if cp7.Centering || cp7.ReconcileOrientation {
		t.Errorf("common-prefix bias7 (raw source) flags = centering %v reconcile %v; want false/false",
			cp7.Centering, cp7.ReconcileOrientation)
	}
	if _, ok := byKey[paramKey(2, 1, 6, 65, false)]; ok {
		t.Error("common-prefix bias 6 (breakover 65) must not be feasible at count 64")
	}
}

func TestApplyIngestDisabledSchedulesNothing(t *testing.T) {
	reset(t)
	s := newStore(t)
	seedParam(t, v1.Curve_CURVE_SECP256K1, v1.Algo_ALGO_ECDSA, 64)
	s.DisableScheduling()
	pubkey := []byte("pubkey-sched-off")

	crosses, _, err := ingestAndDrain(t, s, context.Background(), pgstore.IngestUpdate{
		Pubkey: pubkey, KeyID: keyIDOf(t, s, pubkey), Source: testSource,
		Curve: v1.Curve_CURVE_SECP256K1, Algo: v1.Algo_ALGO_ECDSA, Sigs: realECDSASigs(t, 64),
	})
	if err != nil {
		t.Fatalf("ApplyIngest: %v", err)
	}
	if len(crosses) != 0 {
		t.Fatalf("disabled scheduling returned %d crosses, want 0", len(crosses))
	}
	if n := dispatchedCount(t, pubkey); n != 0 {
		t.Fatalf("disabled scheduling published %d jobs, want 0", n)
	}
	count, watermark, status, _ := keyRow(t, pubkey)
	if count != 64 || watermark != 64 || status != 1 {
		t.Fatalf("key = count %d, watermark %d, status %d; want 64/64/1", count, watermark, status)
	}
}

func TestApplyIngestSchedulesGenuineSchnorrSource(t *testing.T) {
	reset(t)
	const schnorrSource = "bitcoin-schnorr"
	registerSource(t, schnorrSource, true)
	cfg, err := params.LoadBytes([]byte(`{
	  "curves": { "SECP256K1": {
	    "reduction": "bkz", "reduction_params": {"block_size": 20},
	    "algos": {
	      "ECDSA": { "end": {
	        "zero_prefix": {"bias_loss": 2.0, "min_bias": 5}, "zero_suffix": {"bias_loss": 2.0, "min_bias": 5},
	        "common_prefix": {"bias_loss": 2.0, "min_bias": 5}, "common_suffix": {"bias_loss": 2.0, "min_bias": 5},
	        "zero_prefix_normalized": {"bias_loss": 2.0, "min_bias": 6}, "zero_suffix_normalized": {"bias_loss": 2.0, "min_bias": 6}
	      } },
	      "SCHNORR": { "end": {
	        "zero_prefix": {"bias_loss": 2.0, "min_bias": 5}, "zero_suffix": {"bias_loss": 2.0, "min_bias": 5},
	        "common_prefix": {"bias_loss": 2.0, "min_bias": 5}, "common_suffix": {"bias_loss": 2.0, "min_bias": 5},
	        "zero_prefix_normalized": {"bias_loss": 2.0, "min_bias": 6}, "zero_suffix_normalized": {"bias_loss": 2.0, "min_bias": 6}
	      } }
	    }
	  } }
	}`))
	if err != nil {
		t.Fatalf("load config: %v", err)
	}
	s := newStore(t)
	s.UseConfigScheduler(cfg)
	pubkey := []byte("pubkey-schnorr-source")

	keyID, err := s.GetOrCreateKeyID(context.Background(), pubkey,
		v1.Curve_CURVE_SECP256K1, v1.Algo_ALGO_SCHNORR)
	if err != nil {
		t.Fatalf("GetOrCreateKeyID: %v", err)
	}
	if _, _, err := ingestAndDrain(t, s, context.Background(), pgstore.IngestUpdate{
		Pubkey: pubkey, KeyID: keyID, Source: schnorrSource, Normalized: true,
		Curve: v1.Curve_CURVE_SECP256K1, Algo: v1.Algo_ALGO_SCHNORR, Sigs: schnorrSigs(t, 64),
	}); err != nil {
		t.Fatalf("ApplyIngest: %v", err)
	}
	byKey := scheduledParamsByKey(t, pubkey)
	if len(byKey) < 2 {
		t.Fatalf("got %d scheduled params, want several (collapsed frontier spreads biases across counts)", len(byKey))
	}
	zp6, ok := byKey[paramKey(1, 1, 6, 64, true)]
	if !ok {
		t.Fatalf("zero-prefix bias 6 (normalized) not scheduled at its breakover 64")
	}
	if zp6.Centering || zp6.ReconcileOrientation {
		t.Errorf("zero-prefix bias6 flags = centering %v reconcile %v; want false/false (normalized zero)",
			zp6.Centering, zp6.ReconcileOrientation)
	}
	cp7, ok := byKey[paramKey(2, 1, 7, 53, false)]
	if !ok {
		t.Fatalf("common-prefix bias 7 not scheduled at its breakover 53")
	}
	if !cp7.ReconcileOrientation {
		t.Errorf("common-prefix bias7 reconcile = false, want true (normalized source)")
	}
	if cp7.Centering {
		t.Errorf("common-prefix bias7 centering = true, want false (common never centres)")
	}

	var algo int16
	if err := pool.QueryRow(context.Background(),
		`SELECT algo FROM bn.keys WHERE pubkey=$1 AND source=$2`, pubkey, schnorrSource).Scan(&algo); err != nil {
		t.Fatalf("read key algo: %v", err)
	}
	if algo != int16(v1.Algo_ALGO_SCHNORR) {
		t.Fatalf("key algo = %d, want %d (SCHNORR)", algo, int16(v1.Algo_ALGO_SCHNORR))
	}
	jobs := dispatchedJobs(t, pubkey)
	if len(jobs) < 1 {
		t.Fatalf("got %d outbox jobs, want at least 1 (one windowed row per feasible param)", len(jobs))
	}
	for _, j := range jobs {
		if j.Algo != v1.Algo_ALGO_SCHNORR {
			t.Fatalf("job algo = %v, want SCHNORR", j.Algo)
		}
	}
}

func TestApplyIngestSchedulesCollapsedFrontier(t *testing.T) {
	reset(t)
	s := newStore(t)
	pubkey := []byte("pubkey-thresh")
	col8 := seedGridColumn(t, 8, 12, 12)
	col10 := seedGridColumn(t, 10, 9, 12)
	col12 := seedGridColumn(t, 12, 5, 12)

	crossings, _, err := applyDelta(t, s, pgstore.IngestUpdate{
		Pubkey: pubkey, Source: testSource, Curve: v1.Curve_CURVE_SECP256K1, Algo: v1.Algo_ALGO_ECDSA,
	}, 12)
	if err != nil {
		t.Fatalf("ApplyIngest: %v", err)
	}
	if crossings["zero_prefix"] != 3 {
		t.Fatalf("newly-crossed = %v, want zero_prefix:3 (biases 8/10/12 @ 12/9/5)", crossings)
	}

	count, watermark, status, _ := keyRow(t, pubkey)
	if count != 12 || watermark != 12 || status != 1 {
		t.Fatalf("key = count %d, watermark %d, status %d; want 12/12/1", count, watermark, status)
	}

	want := map[string]int{col8[12]: 12, col10[9]: 9, col12[5]: 5}
	rows := dispatchedWindowRows(t, pubkey)
	if len(rows) != 3 {
		t.Fatalf("got %d windowed rows, want 3 (one per breakover rung)", len(rows))
	}
	for _, wr := range rows {
		if wr.source != testSource {
			t.Errorf("row source = %q, want %q", wr.source, testSource)
		}
		n, ok := want[wr.paramIDs[0]]
		if !ok {
			t.Errorf("unexpected param id %s, want a breakover row of biases 8/10/12", wr.paramIDs[0])
			continue
		}
		if wr.fetchCount != n {
			t.Errorf("param %s fetch_count = %d, want %d (its window size N)", wr.paramIDs[0], wr.fetchCount, n)
		}
		if got := len(wr.windowEndSeqs); got != 12-n+1 {
			t.Errorf("param %s (N=%d) has %d windows, want %d (ends at ordinals [%d,12])", wr.paramIDs[0], n, got, 12-n+1, n)
		}
	}
}

func TestApplyIngestCollapseKeepsSmallestAtSharedBreakover(t *testing.T) {
	reset(t)
	s := newStore(t)
	pubkey := []byte("pubkey-shared-breakover")
	col12 := seedGridColumn(t, 12, 5, 5)
	seedGridColumn(t, 14, 5, 5)

	crossings, _, err := applyDelta(t, s, pgstore.IngestUpdate{
		Pubkey: pubkey, Source: testSource, Curve: v1.Curve_CURVE_SECP256K1, Algo: v1.Algo_ALGO_ECDSA,
	}, 5)
	if err != nil {
		t.Fatalf("ApplyIngest: %v", err)
	}
	if crossings["zero_prefix"] != 1 {
		t.Fatalf("newly-crossed = %v, want zero_prefix:1 (the single collapsed rung)", crossings)
	}
	byKey := scheduledParamsByKey(t, pubkey)
	if len(byKey) != 1 {
		t.Fatalf("scheduled %d params, want 1 (the collapsed rung)", len(byKey))
	}
	p, ok := byKey[col12[5]]
	if !ok {
		t.Fatalf("scheduled params = %v, want the bias-12 breakover row (%s)", byKey, col12[5])
	}
	if p.BiasSize != 12 {
		t.Errorf("kept bias_size = %d, want 12 (smallest at breakover 5; a MAX collapse keeps 14)", p.BiasSize)
	}
}

func TestApplyIngestSchedulesNewlyFeasibleBiasAtBreakover(t *testing.T) {
	reset(t)
	s := newStore(t)
	ctx := context.Background()
	pubkey := []byte("pubkey-newly-feasible")
	seedGridColumn(t, 9, 5, 12)
	col8 := seedGridColumn(t, 8, 8, 12)
	seedGridColumn(t, 7, 12, 12)
	keyID := keyIDOf(t, s, pubkey)
	seedSourceSigs(t, keyID, testSource, 5)
	if _, err := pool.Exec(ctx,
		`INSERT INTO bn.keys (pubkey, source, curve, algo, signature_count, last_scheduled_signature_count, status)
		 VALUES ($1,$2,1,1,5,5,1)`, pubkey, testSource); err != nil {
		t.Fatalf("seed key at 5/5: %v", err)
	}

	crossings, _, err := applyDelta(t, s, pgstore.IngestUpdate{
		Pubkey: pubkey, Source: testSource, Curve: v1.Curve_CURVE_SECP256K1, Algo: v1.Algo_ALGO_ECDSA,
	}, 5)
	if err != nil {
		t.Fatalf("ApplyIngest: %v", err)
	}
	if crossings["zero_prefix"] != 1 {
		t.Fatalf("newly-crossed = %v, want zero_prefix:1 (only bias 8)", crossings)
	}
	rows := dispatchedWindowRows(t, pubkey)
	if len(rows) != 2 {
		t.Fatalf("got %d windowed rows, want 2 (bias 8 newly feasible + bias 9 trailing)", len(rows))
	}
	byParam := map[string]dispatchedWindowRow{}
	for _, wr := range rows {
		byParam[wr.paramIDs[0]] = wr
	}
	if wr, ok := byParam[col8[8]]; !ok || len(wr.windowEndSeqs) != 3 {
		t.Errorf("bias-8 row = %+v (present=%v), want 3 windows (ends [8,10])", wr, ok)
	}
	if wr, ok := byParam[paramKey(1, 1, 9, 5, false)]; !ok || len(wr.windowEndSeqs) != 5 {
		t.Errorf("bias-9 trailing row = %+v (present=%v), want 5 windows (ends [6,10])", wr, ok)
	}
}

func TestApplyIngestGrowthWithinZoneSchedulesTrailingWindow(t *testing.T) {
	reset(t)
	s := newStore(t)
	ctx := context.Background()
	pubkey := []byte("pubkey-zone")
	seedGridColumn(t, 9, 5, 12)
	seedGridColumn(t, 7, 12, 12)
	keyID := keyIDOf(t, s, pubkey)
	seedSourceSigs(t, keyID, testSource, 10)
	if _, err := pool.Exec(ctx,
		`INSERT INTO bn.keys (pubkey, source, curve, algo, signature_count, last_scheduled_signature_count, status)
		 VALUES ($1,$2,1,1,10,10,1)`, pubkey, testSource); err != nil {
		t.Fatalf("seed key at 10/10: %v", err)
	}

	crosses, _, err := applyDelta(t, s, pgstore.IngestUpdate{
		Pubkey: pubkey, Source: testSource, Curve: v1.Curve_CURVE_SECP256K1, Algo: v1.Algo_ALGO_ECDSA,
	}, 1)
	if err != nil {
		t.Fatalf("ApplyIngest: %v", err)
	}
	if len(crosses) != 0 {
		t.Fatalf("got %d crosses, want 0 (no NEW breakover in (10,11])", len(crosses))
	}
	if count, wm, _, _ := keyRow(t, pubkey); count != 11 || wm != 11 {
		t.Fatalf("key = %d/%d, want 11/11 (watermark advances even with no crossing)", count, wm)
	}
	rows := dispatchedWindowRows(t, pubkey)
	if len(rows) != 1 {
		t.Fatalf("got %d windowed rows, want 1 (bias 9 trailing window)", len(rows))
	}
	if got := rows[0].paramIDs; len(got) != 1 || got[0] != paramKey(1, 1, 9, 5, false) {
		t.Fatalf("windowed row params = %v, want [bias-9 breakover row]", got)
	}
	if got := len(rows[0].windowEndSeqs); got != 1 {
		t.Fatalf("bias-9 row has %d windows, want 1 (the single window ending at ordinal 11)", got)
	}
}

func TestApplyIngestAboveCapStopsAtMinBias(t *testing.T) {
	reset(t)
	s := newStore(t)
	pubkey := []byte("pubkey-cap")
	col8 := seedGridColumn(t, 8, 12, 12)
	col10 := seedGridColumn(t, 10, 9, 12)

	crossings, _, err := applyDelta(t, s, pgstore.IngestUpdate{
		Pubkey: pubkey, Source: testSource, Curve: v1.Curve_CURVE_SECP256K1, Algo: v1.Algo_ALGO_ECDSA,
	}, 20)
	if err != nil {
		t.Fatalf("ApplyIngest 20: %v", err)
	}
	if crossings["zero_prefix"] != 2 {
		t.Fatalf("newly-crossed = %v, want zero_prefix:2 (bias 8@12, bias 10@9)", crossings)
	}
	sched := scheduledParamIDs(t, pubkey)
	if !sched[col8[12]] || !sched[col10[9]] {
		t.Fatalf("scheduled params = %v, want to include %s (bias 8@12) and %s (bias 10@9)", sched, col8[12], col10[9])
	}

	crossings, _, err = applyDelta(t, s, pgstore.IngestUpdate{
		Pubkey: pubkey, Source: testSource, Curve: v1.Curve_CURVE_SECP256K1, Algo: v1.Algo_ALGO_ECDSA,
	}, 5)
	if err != nil {
		t.Fatalf("ApplyIngest 25: %v", err)
	}
	if len(crossings) != 0 {
		t.Fatalf("got %v crossings past CAP, want none (stops at min-bias — no NEW rung)", crossings)
	}
	if n := len(dispatchedWindowRows(t, pubkey)); n != 4 {
		t.Fatalf("windowed cell-rows = %d, want 4 (2 rungs x 2 ingest bundles of trailing windows)", n)
	}
	if n := dispatchedCount(t, pubkey); n != 2 {
		t.Fatalf("published jobs = %d, want 2 (one shared-pool job per ingest bundle, C->1)", n)
	}
}

func TestApplyIngestPerClassCapIsIndependent(t *testing.T) {
	reset(t)
	s := newStore(t)
	pubkey := []byte("pubkey-perclass")
	zCol := seedGridColumn(t, 11, 4, 8)
	seedGridColumn(t, 9, 8, 8)
	cCol15 := seedCommonGridColumn(t, 15, 3, 6)
	cCol13 := seedCommonGridColumn(t, 13, 6, 6)

	crossings, _, err := applyDelta(t, s, pgstore.IngestUpdate{
		Pubkey: pubkey, Source: testSource, Curve: v1.Curve_CURVE_SECP256K1, Algo: v1.Algo_ALGO_ECDSA,
	}, 7)
	if err != nil {
		t.Fatalf("ApplyIngest: %v", err)
	}
	if crossings["zero_prefix"] != 1 || crossings["common_prefix"] != 2 {
		t.Fatalf("newly-crossed = %v, want zero_prefix:1, common_prefix:2", crossings)
	}
	sched := scheduledParamIDs(t, pubkey)
	want := []string{zCol[4], cCol15[3], cCol13[6]}
	if len(sched) != len(want) {
		t.Fatalf("scheduled params = %v, want exactly the 3 breakover rows %v", sched, want)
	}
	for _, id := range want {
		if !sched[id] {
			t.Errorf("missing scheduled param %s (a per-class breakover row)", id)
		}
	}
}

func dispatchedCount(t *testing.T, pubkey []byte) int {
	t.Helper()
	return len(dispatchedJobs(t, pubkey))
}

func TestDispatchStampsPerScopeWindowedCells(t *testing.T) {
	reset(t)
	s := newStore(t)
	ctx := context.Background()
	pubkey := []byte("pubkey-embed-cols")

	keyID := keyIDOf(t, s, pubkey)
	seedSourceSigs(t, keyID, "ethereum", 5)
	if _, err := pool.Exec(ctx,
		`INSERT INTO bn.keys (pubkey, source, curve, algo, signature_count, last_scheduled_signature_count, status)
		 VALUES ($1,'ethereum',1,1,5,5,1)`, pubkey); err != nil {
		t.Fatalf("seed ethereum row: %v", err)
	}
	seedGridColumn(t, 12, 3, 7)
	seedGridColumn(t, 10, 5, 7)
	seedGridColumn(t, 8, 7, 7)

	if _, _, err := ingestAndDrain(t, s, ctx, pgstore.IngestUpdate{
		Pubkey: pubkey, KeyID: keyID, Source: "gnosis",
		Curve: v1.Curve_CURVE_SECP256K1, Algo: v1.Algo_ALGO_ECDSA, Sigs: realECDSASigs(t, 3),
	}); err != nil {
		t.Fatalf("ApplyIngest: %v", err)
	}

	rows := dispatchedWindowRows(t, pubkey)
	gnosisRows := 0
	pooledFetchCounts := map[int]int{}
	for _, r := range rows {
		switch r.source {
		case "gnosis":
			gnosisRows++
			if r.fetchCount != 3 {
				t.Errorf("gnosis row fetch_count = %d, want 3 (its one bias, N=3)", r.fetchCount)
			}
		case "@pooled":
			pooledFetchCounts[r.fetchCount]++
		default:
			t.Fatalf("unexpected outbox source %q", r.source)
		}
	}
	if gnosisRows != 1 {
		t.Errorf("gnosis outbox rows = %d, want 1", gnosisRows)
	}
	if len(pooledFetchCounts) != 3 || pooledFetchCounts[3] != 1 || pooledFetchCounts[5] != 1 || pooledFetchCounts[7] != 1 {
		t.Errorf("@pooled fetch_counts (N -> rows) = %v, want one row each at N=3/5/7", pooledFetchCounts)
	}
}

func TestApplyIngestSchedulesOffsetCell(t *testing.T) {
	reset(t)
	s := newStore(t)
	pubkey := []byte("pubkey-offset")
	id := seedOffsetParam(t, v1.Curve_CURVE_SECP256K1, v1.Algo_ALGO_ECDSA, 1, 64, 5)

	crossings, _, err := applyDelta(t, s, pgstore.IngestUpdate{
		Pubkey: pubkey, Source: testSource, Curve: v1.Curve_CURVE_SECP256K1, Algo: v1.Algo_ALGO_ECDSA,
	}, 5)
	if err != nil {
		t.Fatalf("ApplyIngest: %v", err)
	}
	if crossings["zero_offset"] != 1 {
		t.Fatalf("newly-crossed = %v, want zero_offset:1", crossings)
	}
	byKey := scheduledParamsByKey(t, pubkey)
	p, ok := byKey[id]
	if !ok {
		t.Fatalf("offset param %s not scheduled; got %v", id, byKey)
	}
	if p.Centering || p.ReconcileOrientation {
		t.Errorf("offset param flags = centering %v, reconcile %v; want false/false", p.Centering, p.ReconcileOrientation)
	}

	jobs := dispatchedJobs(t, pubkey)
	if len(jobs) != 1 {
		t.Fatalf("got %d outbox jobs, want 1", len(jobs))
	}
	if got := jobParamIDs(jobs[0]); len(got) != 1 || got[0] != id {
		t.Fatalf("outbox param ids = %v, want [%s]", got, id)
	}
}

func TestApplyIngestSchedulesOffsetCellForNormalizedSource(t *testing.T) {
	reset(t)
	registerSource(t, "normoffset", true)
	s := newStore(t)
	pubkey := []byte("pubkey-offset-norm")
	id := seedOffsetParam(t, v1.Curve_CURVE_SECP256K1, v1.Algo_ALGO_ECDSA, 1, 64, 5)

	crossings, _, err := applyDelta(t, s, pgstore.IngestUpdate{
		Pubkey: pubkey, Source: "normoffset", Curve: v1.Curve_CURVE_SECP256K1, Algo: v1.Algo_ALGO_ECDSA,
	}, 5)
	if err != nil {
		t.Fatalf("ApplyIngest: %v", err)
	}
	if crossings["zero_offset"] != 1 {
		t.Fatalf("newly-crossed = %v, want zero_offset:1 (zero-offset must schedule for a normalized source)", crossings)
	}
	byKey := scheduledParamsByKey(t, pubkey)
	p, ok := byKey[id]
	if !ok {
		t.Fatalf("offset param %s not scheduled; got %v", id, byKey)
	}
	if p.Centering || p.ReconcileOrientation {
		t.Errorf("offset param flags = centering %v, reconcile %v; want false/false", p.Centering, p.ReconcileOrientation)
	}

	jobs := dispatchedJobs(t, pubkey)
	if len(jobs) != 1 {
		t.Fatalf("got %d outbox jobs, want 1", len(jobs))
	}
	if got := jobParamIDs(jobs[0]); len(got) != 1 || got[0] != id {
		t.Fatalf("outbox param ids = %v, want [%s]", got, id)
	}
}

func TestApplyIngestBundlesAllFeasibleOffsets(t *testing.T) {
	reset(t)
	s := newStore(t)
	pubkey := []byte("pubkey-multi-offset")
	offsets := []int{16, 32, 48}
	idOffset := map[string]int{}
	for _, off := range offsets {
		id := seedOffsetParam(t, v1.Curve_CURVE_SECP256K1, v1.Algo_ALGO_ECDSA, 1, off, 5)
		idOffset[id] = off
	}

	crossings, _, err := applyDelta(t, s, pgstore.IngestUpdate{
		Pubkey: pubkey, Source: testSource, Curve: v1.Curve_CURVE_SECP256K1, Algo: v1.Algo_ALGO_ECDSA,
	}, 5)
	if err != nil {
		t.Fatalf("ApplyIngest: %v", err)
	}
	if crossings["zero_offset"] != 3 {
		t.Fatalf("newly-crossed = %v, want zero_offset:3 (offsets 16/32/48 at count 5)", crossings)
	}

	rows := dispatchedWindowRows(t, pubkey)
	if len(rows) != len(offsets) {
		t.Fatalf("got %d windowed rows, want %d (one per offset)", len(rows), len(offsets))
	}
	gotOffsets := map[int]bool{}
	for _, wr := range rows {
		off, ok := idOffset[wr.paramIDs[0]]
		if !ok {
			t.Errorf("row carries unexpected param id %s", wr.paramIDs[0])
			continue
		}
		gotOffsets[off] = true
		if len(wr.windowEndSeqs) != 1 {
			t.Errorf("offset %d row has %d windows, want 1 (fresh key, N=5)", off, len(wr.windowEndSeqs))
		}
	}
	for _, off := range offsets {
		if !gotOffsets[off] {
			t.Errorf("offset %d not scheduled (dropped)", off)
		}
	}
}

func TestApplyIngestIdempotentOnRedelivery(t *testing.T) {
	reset(t)
	s := newStore(t)
	ctx := context.Background()
	pubkey := []byte("pubkey-redeliver")
	seedParam(t, v1.Curve_CURVE_SECP256K1, v1.Algo_ALGO_ECDSA, 2)
	seedParam(t, v1.Curve_CURVE_SECP256K1, v1.Algo_ALGO_ECDSA, 5)
	u := pgstore.IngestUpdate{
		Pubkey: pubkey, KeyID: keyIDOf(t, s, pubkey), Source: testSource,
		Curve: v1.Curve_CURVE_SECP256K1, Algo: v1.Algo_ALGO_ECDSA, Sigs: realECDSASigs(t, 5),
	}

	if _, _, err := ingestAndDrain(t, s, ctx, u); err != nil {
		t.Fatalf("first apply: %v", err)
	}
	if _, _, err := ingestAndDrain(t, s, ctx, u); err != nil {
		t.Fatalf("second apply: %v", err)
	}
	if n := dispatchedCount(t, pubkey); n != 1 {
		t.Fatalf("outbox rows = %d, want 1 (one bundled job, no re-emit on re-delivery)", n)
	}
	if count, _, _, _ := keyRow(t, pubkey); count != 5 {
		t.Fatalf("signature_count = %d, want 5", count)
	}
}

func TestApplyIngestKeepsHigherCount(t *testing.T) {
	reset(t)
	resetSigs(t)
	s := newStore(t)
	ctx := context.Background()
	pubkey := []byte("pubkey-monotone")
	keyID := keyIDOf(t, s, pubkey)
	seedParam(t, v1.Curve_CURVE_SECP256K1, v1.Algo_ALGO_ECDSA, 5)

	tenSigs := realECDSASigs(t, 10)
	if _, _, err := ingestAndDrain(t, s, ctx, pgstore.IngestUpdate{
		Pubkey: pubkey, KeyID: keyID, Source: testSource, Curve: v1.Curve_CURVE_SECP256K1, Algo: v1.Algo_ALGO_ECDSA, Sigs: tenSigs,
	}); err != nil {
		t.Fatalf("apply 10: %v", err)
	}
	crosses, _, err := ingestAndDrain(t, s, ctx, pgstore.IngestUpdate{
		Pubkey: pubkey, KeyID: keyID, Source: testSource, Curve: v1.Curve_CURVE_SECP256K1, Algo: v1.Algo_ALGO_ECDSA, Sigs: tenSigs[:5],
	})
	if err != nil {
		t.Fatalf("redeliver subset: %v", err)
	}
	if len(crosses) != 0 {
		t.Fatalf("redelivered subset emitted %d crosses, want 0", len(crosses))
	}
	if count, watermark, _, _ := keyRow(t, pubkey); count != 10 || watermark != 10 {
		t.Fatalf("count/watermark = %d/%d, want 10/10", count, watermark)
	}
}

func TestApplyIngestCountsOnlyGenuinelyNewOnPartialOverlap(t *testing.T) {
	reset(t)
	resetSigs(t)
	s := newStore(t)
	ctx := context.Background()
	pubkey := []byte("pubkey-partial-overlap")
	keyID := keyIDOf(t, s, pubkey)
	eight := realECDSASigs(t, 8)

	if _, _, err := ingestAndDrain(t, s, ctx, pgstore.IngestUpdate{
		Pubkey: pubkey, KeyID: keyID, Source: testSource,
		Curve: v1.Curve_CURVE_SECP256K1, Algo: v1.Algo_ALGO_ECDSA, Sigs: eight[:5],
	}); err != nil {
		t.Fatalf("apply first 5: %v", err)
	}
	if count, _, _, _ := keyRow(t, pubkey); count != 5 {
		t.Fatalf("after first apply signature_count = %d, want 5", count)
	}
	if _, _, err := ingestAndDrain(t, s, ctx, pgstore.IngestUpdate{
		Pubkey: pubkey, KeyID: keyID, Source: testSource,
		Curve: v1.Curve_CURVE_SECP256K1, Algo: v1.Algo_ALGO_ECDSA, Sigs: eight,
	}); err != nil {
		t.Fatalf("apply all 8 (5 overlap, 3 new): %v", err)
	}
	if count, _, _, _ := keyRow(t, pubkey); count != 8 {
		t.Fatalf("after overlapping apply signature_count = %d, want 8 (delta = 3 new only)", count)
	}
}

func TestApplyIngestDrainSchedulesTrailingWindowsOnCountDelta(t *testing.T) {
	reset(t)
	s := newStore(t)
	ctx := context.Background()
	pubkey := []byte("pubkey-watermark")
	keyID := keyIDOf(t, s, pubkey)
	seedSourceSigs(t, keyID, testSource, 5)
	if _, err := pool.Exec(ctx,
		`INSERT INTO bn.keys (pubkey, source, curve, algo, signature_count, last_scheduled_signature_count, status)
		 VALUES ($1,$2,1,1,5,5,1)`, pubkey, testSource); err != nil {
		t.Fatalf("seed key: %v", err)
	}
	seedParam(t, v1.Curve_CURVE_SECP256K1, v1.Algo_ALGO_ECDSA, 7)

	crossings, _, err := applyDelta(t, s, pgstore.IngestUpdate{
		Pubkey: pubkey, Source: testSource, Curve: v1.Curve_CURVE_SECP256K1, Algo: v1.Algo_ALGO_ECDSA,
	}, 3)
	if err != nil {
		t.Fatalf("ApplyIngest: %v", err)
	}
	if crossings["zero_prefix"] != 1 {
		t.Fatalf("newly-crossed = %v, want zero_prefix:1 (bias-128 breakover-7, count-driven)", crossings)
	}
	if sched := scheduledParamIDs(t, pubkey); len(sched) != 1 || !sched[paramKey(1, 1, 128, 7, false)] {
		t.Fatalf("scheduled params = %v, want [%s] (the bias-128 breakover-7 row)", sched, paramKey(1, 1, 128, 7, false))
	}
	count, watermark, _, _ := keyRow(t, pubkey)
	if watermark != 8 {
		t.Fatalf("watermark = %d, want 8 (the dispatcher owns + advances it to count)", watermark)
	}
	if count != 8 {
		t.Fatalf("count = %d, want 8", count)
	}
	rows := dispatchedWindowRows(t, pubkey)
	if len(rows) != 1 || len(rows[0].windowEndSeqs) != 2 {
		t.Fatalf("windowed rows = %+v, want one row with 2 windows (ends [7,8])", rows)
	}
}

func TestApplyIngestDupNonceRecoveryStops(t *testing.T) {
	reset(t)
	s := newStore(t)
	ctx := context.Background()
	pubkey := []byte("pubkey-broken")
	keyID := keyIDOf(t, s, pubkey)
	seedParam(t, v1.Curve_CURVE_SECP256K1, v1.Algo_ALGO_ECDSA, 2)

	if _, _, err := ingestAndDrain(t, s, ctx, pgstore.IngestUpdate{
		Pubkey: pubkey, KeyID: keyID, Source: testSource, Curve: v1.Curve_CURVE_SECP256K1, Algo: v1.Algo_ALGO_ECDSA, Sigs: realECDSASigs(t, 5),
	}); err != nil {
		t.Fatalf("first apply: %v", err)
	}
	nBefore := dispatchedCount(t, pubkey)
	if nBefore != 1 {
		t.Fatalf("expected 1 published job before recovery, got %d", nBefore)
	}

	priv := []byte("recovered-key")
	recSig := realECDSASigs(t, 1)
	crosses, _, err := ingestAndDrain(t, s, ctx, pgstore.IngestUpdate{
		Pubkey: pubkey, KeyID: keyID, Source: testSource, Curve: v1.Curve_CURVE_SECP256K1, Algo: v1.Algo_ALGO_ECDSA,
		Sigs: recSig, Recovered: priv, RecoveredCause: pgstore.CauseDupNonce,
		ExhibitedClasses: []pgstore.ClassFinding{{
			Class: pgstore.BreakClassFor(pgstore.CauseDupNonce),
			Sigs:  []pgstore.SignatureRef{{R: recSig[0].R, MsgHash: recSig[0].MsgHash}},
		}},
	})
	if err != nil {
		t.Fatalf("dup-nonce apply: %v", err)
	}
	if len(crosses) != 0 {
		t.Fatalf("broken key emitted %d crosses, want 0", len(crosses))
	}
	if n := dispatchedCount(t, pubkey); n != nBefore {
		t.Fatalf("broken key published %d new jobs, want 0", n-nBefore)
	}
	_, _, status, recovered := keyRow(t, pubkey)
	if status != 2 {
		t.Fatalf("status = %d, want 2 (BROKEN)", status)
	}
	if string(recovered) != string(priv) {
		t.Fatalf("recovered = %q, want %q", recovered, priv)
	}
}

func TestApplyIngestRecordsRecoveryProvenanceWithCause(t *testing.T) {
	reset(t)
	s := newStore(t)
	ctx := context.Background()
	pubkey := []byte("pubkey-ingest-recovery")
	keyID := keyIDOf(t, s, pubkey)
	seedParam(t, v1.Curve_CURVE_SECP256K1, v1.Algo_ALGO_ECDSA, 2)

	recSigs := []pgstore.SignatureRef{
		{R: testScalarBytes(7001), MsgHash: testScalarBytes(7002)},
		{R: testScalarBytes(7003), MsgHash: testScalarBytes(7004)},
	}
	if _, _, err := ingestAndDrain(t, s, ctx, pgstore.IngestUpdate{
		Pubkey: pubkey, KeyID: keyID, Source: testSource,
		Curve: v1.Curve_CURVE_SECP256K1, Algo: v1.Algo_ALGO_ECDSA,
		Sigs: realECDSASigs(t, 1), Recovered: []byte("recovered-key"),
		RecoveredCause: pgstore.CauseDupNonce,
		ExhibitedClasses: []pgstore.ClassFinding{{
			Class: pgstore.BreakClassFor(pgstore.CauseDupNonce), Sigs: recSigs,
		}},
	}); err != nil {
		t.Fatalf("ApplyIngest recovery: %v", err)
	}

	wantClass := int(pgstore.BreakClassFor(pgstore.CauseDupNonce))
	if got := keyBreakClasses(t, pubkey); !eqInts(got, []int{wantClass}) {
		t.Fatalf("key_break_class = %v, want [%d] (dup-nonce cause)", got, wantClass)
	}
	got := replaySigRefs(t, keyBreakReplay(t, pubkey, wantClass))
	if len(got) != len(recSigs) {
		t.Fatalf("replay signatures = %d, want %d", len(got), len(recSigs))
	}
	for _, want := range recSigs {
		if !containsSig(got, want) {
			t.Errorf("missing replay signature for (r=%x, msg_hash=%x)", want.R, want.MsgHash)
		}
	}
}

func TestApplyIngestReportsRecoveryTransition(t *testing.T) {
	reset(t)
	s := newStore(t)
	ctx := context.Background()
	pubkey := []byte("pubkey-report-transition")
	keyID := keyIDOf(t, s, pubkey)
	seedParam(t, v1.Curve_CURVE_SECP256K1, v1.Algo_ALGO_ECDSA, 2)

	_, recovered, err := ingestAndDrain(t, s, ctx, pgstore.IngestUpdate{
		Pubkey: pubkey, KeyID: keyID, Source: testSource, Curve: v1.Curve_CURVE_SECP256K1, Algo: v1.Algo_ALGO_ECDSA, Sigs: realECDSASigs(t, 5),
	})
	if err != nil {
		t.Fatalf("first apply: %v", err)
	}
	if recovered {
		t.Fatal("plain ingest reported a recovery transition, want false")
	}

	_, recovered, err = ingestAndDrain(t, s, ctx, pgstore.IngestUpdate{
		Pubkey: pubkey, KeyID: keyID, Source: testSource, Curve: v1.Curve_CURVE_SECP256K1, Algo: v1.Algo_ALGO_ECDSA,
		Sigs: realECDSASigs(t, 1), Recovered: []byte("recovered-key"), RecoveredCause: pgstore.CauseDupNonce,
		ExhibitedClasses: []pgstore.ClassFinding{{Class: pgstore.ClassIntraKeyReuse}},
	})
	if err != nil {
		t.Fatalf("dup-nonce apply: %v", err)
	}
	if !recovered {
		t.Fatal("dup-nonce recovery did not report a transition, want true")
	}
}

func TestApplyIngestKEqualDTransitionsToBroken(t *testing.T) {
	reset(t)
	s := newStore(t)
	ctx := context.Background()
	pubkey := []byte("pubkey-kequald")
	keyID := keyIDOf(t, s, pubkey)
	seedParam(t, v1.Curve_CURVE_SECP256K1, v1.Algo_ALGO_ECDSA, 2)

	if _, _, err := ingestAndDrain(t, s, ctx, pgstore.IngestUpdate{
		Pubkey: pubkey, KeyID: keyID, Source: testSource, Curve: v1.Curve_CURVE_SECP256K1, Algo: v1.Algo_ALGO_ECDSA, Sigs: realECDSASigs(t, 5),
	}); err != nil {
		t.Fatalf("first apply: %v", err)
	}
	nBefore := dispatchedCount(t, pubkey)
	if nBefore != 1 {
		t.Fatalf("expected 1 published job before recovery, got %d", nBefore)
	}

	priv := []byte("recovered-kequald-key")
	recSig := realECDSASigs(t, 1)
	crosses, _, err := ingestAndDrain(t, s, ctx, pgstore.IngestUpdate{
		Pubkey: pubkey, KeyID: keyID, Source: testSource, Curve: v1.Curve_CURVE_SECP256K1, Algo: v1.Algo_ALGO_ECDSA,
		Sigs: recSig, Recovered: priv, RecoveredCause: pgstore.CauseKEqualD,
		ExhibitedClasses: []pgstore.ClassFinding{{
			Class: pgstore.BreakClassFor(pgstore.CauseKEqualD),
			Sigs:  []pgstore.SignatureRef{{R: recSig[0].R, MsgHash: recSig[0].MsgHash}},
		}},
	})
	if err != nil {
		t.Fatalf("k==d apply: %v", err)
	}
	if len(crosses) != 0 {
		t.Fatalf("broken key emitted %d crosses, want 0", len(crosses))
	}
	if n := dispatchedCount(t, pubkey); n != nBefore {
		t.Fatalf("broken key published %d new jobs, want 0", n-nBefore)
	}
	_, _, status, recovered := keyRow(t, pubkey)
	if status != 2 {
		t.Fatalf("status = %d, want 2 (BROKEN)", status)
	}
	if string(recovered) != string(priv) {
		t.Fatalf("recovered = %q, want %q", recovered, priv)
	}
}

func TestApplyIngestKEqualDNoOpWhenAlreadyBroken(t *testing.T) {
	reset(t)
	s := newStore(t)
	ctx := context.Background()
	pubkey := []byte("pubkey-already-hnp")
	keyID := keyIDOf(t, s, pubkey)
	hnpKey := []byte("hnp-recovered")
	if _, err := pool.Exec(ctx,
		`INSERT INTO bn.keys (pubkey, source, curve, algo, signature_count, last_scheduled_signature_count, status, recovered_private_key)
		 VALUES ($1,$3,1,1,5,5,2,$2)`, pubkey, hnpKey, testSource); err != nil {
		t.Fatalf("seed broken-hnp key: %v", err)
	}

	if _, _, err := ingestAndDrain(t, s, ctx, pgstore.IngestUpdate{
		Pubkey: pubkey, KeyID: keyID, Source: testSource, Curve: v1.Curve_CURVE_SECP256K1, Algo: v1.Algo_ALGO_ECDSA,
		Sigs: realECDSASigs(t, 1), Recovered: []byte("kequald-key"), RecoveredCause: pgstore.CauseKEqualD,
	}); err != nil {
		t.Fatalf("k==d apply on broken key: %v", err)
	}
	_, _, status, recovered := keyRow(t, pubkey)
	if status != 2 {
		t.Fatalf("status = %d, want 2 (unchanged BROKEN)", status)
	}
	if string(recovered) != string(hnpKey) {
		t.Fatalf("recovered = %q, want %q (first-break-wins preserved)", recovered, hnpKey)
	}
}

func TestApplyResultSuccessTransitionsActiveKey(t *testing.T) {
	reset(t)
	s := newStore(t)
	ctx := context.Background()
	pubkey := []byte("pubkey-success")
	other := []byte("pubkey-other")
	if _, err := pool.Exec(ctx,
		`INSERT INTO bn.pubkeys (pubkey, curve, algo) VALUES ($1,1,1),($2,1,1)
		 ON CONFLICT (pubkey) DO NOTHING`, pubkey, other); err != nil {
		t.Fatalf("seed pubkeys: %v", err)
	}
	if _, err := pool.Exec(ctx,
		`INSERT INTO bn.keys (pubkey, source, curve, algo, signature_count, last_scheduled_signature_count, status)
		 VALUES ($1,$3,1,1,5,5,1), ($2,$3,1,1,3,3,1)`, pubkey, other, testSource); err != nil {
		t.Fatalf("seed keys: %v", err)
	}

	recovered := []byte("\xaa\xbbrecovered-key")
	sum := applyResult(t, s, uuid.New(), successResult(pubkey, testSource, recovered, nil))
	if sum.Transitions != 1 {
		t.Errorf("Transitions = %d, want 1 on ACTIVE→BROKEN", sum.Transitions)
	}

	_, _, status, gotRecovered := keyRow(t, pubkey)
	if status != 2 {
		t.Fatalf("status = %d, want 2 (BROKEN)", status)
	}
	if string(gotRecovered) != string(recovered) {
		t.Fatalf("recovered = %x, want %x", gotRecovered, recovered)
	}
	_, _, otherStatus, _ := keyRow(t, other)
	if otherStatus != 1 {
		t.Fatalf("unrelated key status = %d, want 1 (ACTIVE, untouched)", otherStatus)
	}
}

func TestApplyResultSuccessReDeliveryOnBrokenHNP(t *testing.T) {
	reset(t)
	s := newStore(t)
	ctx := context.Background()
	pubkey := []byte("pubkey-broken-hnp")
	firstKey := []byte("first-recovered")
	if _, err := pool.Exec(ctx,
		`INSERT INTO bn.keys (pubkey, source, curve, algo, signature_count, last_scheduled_signature_count, status, recovered_private_key)
		 VALUES ($1,$3,1,1,5,5,2,$2)`, pubkey, firstKey, testSource); err != nil {
		t.Fatalf("seed key: %v", err)
	}

	secondKey := []byte("second-recovered")
	sum := applyResult(t, s, uuid.New(), successResult(pubkey, testSource, secondKey, nil))
	if sum.Transitions != 0 {
		t.Errorf("Transitions = %d on re-delivery, want 0 (no UPDATE)", sum.Transitions)
	}
	_, _, status, gotRecovered := keyRow(t, pubkey)
	if status != 2 {
		t.Fatalf("status = %d, want 2 (unchanged BROKEN)", status)
	}
	if string(gotRecovered) != string(firstKey) {
		t.Fatalf("recovered = %x, want %x (first-write-wins preserved)", gotRecovered, firstKey)
	}
}

func TestApplyResultSuccessNoOpOnBrokenDupNonce(t *testing.T) {
	reset(t)
	s := newStore(t)
	ctx := context.Background()
	pubkey := []byte("pubkey-broken-dup")
	dupKey := []byte("dup-nonce-key")
	if _, err := pool.Exec(ctx,
		`INSERT INTO bn.keys (pubkey, source, curve, algo, signature_count, last_scheduled_signature_count, status, recovered_private_key)
		 VALUES ($1,$3,1,1,5,5,2,$2)`, pubkey, dupKey, testSource); err != nil {
		t.Fatalf("seed key: %v", err)
	}

	hnpKey := []byte("hnp-recovered")
	sum := applyResult(t, s, uuid.New(), successResult(pubkey, testSource, hnpKey, nil))
	if sum.Transitions != 0 {
		t.Errorf("Transitions = %d on already-BROKEN no-op, want 0", sum.Transitions)
	}
	_, _, status, gotRecovered := keyRow(t, pubkey)
	if status != 2 {
		t.Fatalf("status = %d, want 2 (unchanged BROKEN)", status)
	}
	if string(gotRecovered) != string(dupKey) {
		t.Fatalf("recovered = %x, want %x (dup-nonce key preserved)", gotRecovered, dupKey)
	}
}

func TestApplyResultSuccessUnknownPubkeyNoOp(t *testing.T) {
	reset(t)
	s := newStore(t)
	ctx := context.Background()
	pubkey := []byte("pubkey-absent")
	sum := applyResult(t, s, uuid.New(), successResult(pubkey, testSource, []byte("never-stored"), nil))
	if sum.Transitions != 0 {
		t.Errorf("Transitions = %d on unknown pubkey, want 0", sum.Transitions)
	}
	var exists bool
	if err := pool.QueryRow(ctx, "SELECT exists(SELECT 1 FROM bn.keys WHERE pubkey=$1)", pubkey).Scan(&exists); err != nil {
		t.Fatalf("check key absent: %v", err)
	}
	if exists {
		t.Fatal("ApplyResultSuccess inserted a bn.keys row for an unknown pubkey")
	}
}

func TestLoadSources(t *testing.T) {
	reset(t)
	ctx := context.Background()
	if _, err := pool.Exec(ctx,
		`INSERT INTO bn.sources (source, normalized) VALUES ('bitcoin',true),('tls',false)
		 ON CONFLICT (source) DO UPDATE SET normalized=EXCLUDED.normalized`); err != nil {
		t.Fatalf("seed sources: %v", err)
	}
	m, err := newStore(t).LoadSources(ctx)
	if err != nil {
		t.Fatalf("LoadSources: %v", err)
	}
	if !m["bitcoin"] || m["tls"] {
		t.Fatalf("sources = %v, want bitcoin=true tls=false", m)
	}
}

func TestRegisterSource(t *testing.T) {
	reset(t)
	ctx := context.Background()
	s := newStore(t)

	res, err := s.RegisterSource(ctx, "bitcoin", true, "ECDSA + Schnorr on secp256k1")
	if err != nil {
		t.Fatalf("RegisterSource bitcoin: %v", err)
	}
	if !res.Inserted || res.Existed {
		t.Fatalf("bitcoin first insert: Inserted=%v Existed=%v, want true/false", res.Inserted, res.Existed)
	}

	res, err = s.RegisterSource(ctx, "bitcoin", true, "ignored on conflict")
	if err != nil {
		t.Fatalf("RegisterSource bitcoin idempotent: %v", err)
	}
	if res.Inserted || !res.Existed {
		t.Fatalf("bitcoin re-register: Inserted=%v Existed=%v, want false/true", res.Inserted, res.Existed)
	}

	if _, err := s.RegisterSource(ctx, "bitcoin", false, ""); err == nil {
		t.Fatalf("expected error on normalized conflict")
	}

	m, err := s.LoadSources(ctx)
	if err != nil {
		t.Fatalf("LoadSources: %v", err)
	}
	if !m["bitcoin"] {
		t.Fatalf("bitcoin normalized after conflict = %v, want true", m["bitcoin"])
	}

	if _, err := s.RegisterSource(ctx, "", false, ""); err == nil {
		t.Fatalf("expected error on empty name")
	}
}

func freshPooledCount(t *testing.T, keyID int64) int64 {
	t.Helper()
	var n int64
	if err := pool.QueryRow(context.Background(),
		`SELECT count(*) FROM bn.signatures WHERE key_id=$1`, keyID).Scan(&n); err != nil {
		t.Fatalf("freshPooledCount: %v", err)
	}
	return n
}

func TestApplyIngestPooledCountInductiveInvariant(t *testing.T) {
	reset(t)
	s := newStore(t)
	ctx := context.Background()
	pubkey := []byte("pubkey-pooled-invariant")
	keyID := keyIDOf(t, s, pubkey)

	assertInvariant := func(step string) {
		t.Helper()
		fresh := freshPooledCount(t, keyID)
		stored, _, _, _ := keyRowFor(t, pubkey, "@pooled")
		if stored != fresh {
			t.Fatalf("%s: stored @pooled signature_count=%d, fresh count(*)=%d (invariant: must be equal)",
				step, stored, fresh)
		}
	}

	ethSigs := realECDSASigs(t, 5)
	if _, _, err := ingestAndDrain(t, s, ctx, pgstore.IngestUpdate{
		Pubkey: pubkey, KeyID: keyID, Source: "ethereum",
		Curve: v1.Curve_CURVE_SECP256K1, Algo: v1.Algo_ALGO_ECDSA, Sigs: ethSigs,
	}); err != nil {
		t.Fatalf("step1 ethereum: %v", err)
	}

	gnosisSigs := realECDSASigs(t, 3)
	if _, _, err := ingestAndDrain(t, s, ctx, pgstore.IngestUpdate{
		Pubkey: pubkey, KeyID: keyID, Source: "gnosis",
		Curve: v1.Curve_CURVE_SECP256K1, Algo: v1.Algo_ALGO_ECDSA, Sigs: gnosisSigs,
	}); err != nil {
		t.Fatalf("step2 gnosis activation: %v", err)
	}
	assertInvariant("step2 activation")
	if stored, _, _, _ := keyRowFor(t, pubkey, "@pooled"); stored != 8 {
		t.Fatalf("step2 @pooled count = %d, want 8 (5 eth + 3 gnosis)", stored)
	}

	if _, _, err := ingestAndDrain(t, s, ctx, pgstore.IngestUpdate{
		Pubkey: pubkey, KeyID: keyID, Source: "ethereum",
		Curve: v1.Curve_CURVE_SECP256K1, Algo: v1.Algo_ALGO_ECDSA, Sigs: realECDSASigs(t, 4),
	}); err != nil {
		t.Fatalf("step3 ongoing all-new: %v", err)
	}
	assertInvariant("step3 ongoing all-new")
	if stored, _, _, _ := keyRowFor(t, pubkey, "@pooled"); stored != 12 {
		t.Fatalf("step3 @pooled count = %d, want 12", stored)
	}

	if _, _, err := ingestAndDrain(t, s, ctx, pgstore.IngestUpdate{
		Pubkey: pubkey, KeyID: keyID, Source: "gnosis",
		Curve: v1.Curve_CURVE_SECP256K1, Algo: v1.Algo_ALGO_ECDSA, Sigs: gnosisSigs,
	}); err != nil {
		t.Fatalf("step4 redelivery: %v", err)
	}
	assertInvariant("step4 redelivery delta-0")
	if stored, _, _, _ := keyRowFor(t, pubkey, "@pooled"); stored != 12 {
		t.Fatalf("step4 @pooled count = %d, want 12 (redelivery is a no-op)", stored)
	}

	overlap := append([]pgstore.SigInsert{gnosisSigs[0], gnosisSigs[1]}, realECDSASigs(t, 3)...)
	if _, _, err := ingestAndDrain(t, s, ctx, pgstore.IngestUpdate{
		Pubkey: pubkey, KeyID: keyID, Source: "gnosis",
		Curve: v1.Curve_CURVE_SECP256K1, Algo: v1.Algo_ALGO_ECDSA, Sigs: overlap,
	}); err != nil {
		t.Fatalf("step5 partial-overlap: %v", err)
	}
	assertInvariant("step5 partial-overlap")
	if stored, _, _, _ := keyRowFor(t, pubkey, "@pooled"); stored != 15 {
		t.Fatalf("step5 @pooled count = %d, want 15 (12 + 3 genuinely-new)", stored)
	}
}

func TestApplyIngestPooledCrossingsUnchangedUnderIncrementalCount(t *testing.T) {
	reset(t)
	s := newStore(t)
	ctx := context.Background()
	pubkey := []byte("pubkey-pooled-crossings-incremental")

	keyID := keyIDOf(t, s, pubkey)
	seedSourceSigs(t, keyID, "ethereum", 5)
	seedSourceSigs(t, keyID, "gnosis", 3)
	if _, err := pool.Exec(ctx,
		`INSERT INTO bn.keys (pubkey, source, curve, algo, signature_count, last_scheduled_signature_count, status) VALUES
		   ($1,'ethereum',1,1,5,5,1),
		   ($1,'gnosis',  1,1,3,3,1),
		   ($1,'@pooled', 1,1,8,8,1)`, pubkey); err != nil {
		t.Fatalf("seed multi-source state: %v", err)
	}
	col12 := seedGridColumn(t, 12, 5, 12)
	col10 := seedGridColumn(t, 10, 9, 12)
	seedGridColumn(t, 8, 12, 12)

	crossings, _, err := ingestAndDrain(t, s, ctx, pgstore.IngestUpdate{
		Pubkey: pubkey, KeyID: keyID, Source: "gnosis",
		Curve: v1.Curve_CURVE_SECP256K1, Algo: v1.Algo_ALGO_ECDSA, Sigs: realECDSASigs(t, 3),
	})
	if err != nil {
		t.Fatalf("ApplyIngest: %v", err)
	}

	if crossings["zero_prefix"] != 2 {
		t.Fatalf("newly-crossed = %v, want zero_prefix:2 (gnosis bias12@5 + @pooled bias10@9)", crossings)
	}
	bySource := map[string]map[string]bool{}
	for _, r := range dispatchedWindowRows(t, pubkey) {
		if bySource[r.source] == nil {
			bySource[r.source] = map[string]bool{}
		}
		for _, id := range r.paramIDs {
			bySource[r.source][id] = true
		}
	}
	if g := bySource["gnosis"]; len(g) != 1 || !g[col12[5]] {
		t.Fatalf("gnosis scheduled = %v, want {%s} (bias 12 @ breakover 5)", g, col12[5])
	}
	if p := bySource["@pooled"]; len(p) != 2 || !p[col10[9]] || !p[col12[5]] {
		t.Fatalf("@pooled scheduled = %v, want {%s (new), %s (trailing)}", p, col10[9], col12[5])
	}
	if stored, wm, _, _ := keyRowFor(t, pubkey, "@pooled"); stored != 11 || wm != 11 {
		t.Fatalf("@pooled row = %d/%d, want 11/11", stored, wm)
	}
	if stored, fresh := func() (int64, int64) {
		c, _, _, _ := keyRowFor(t, pubkey, "@pooled")
		return c, freshPooledCount(t, keyID)
	}(); stored != fresh {
		t.Fatalf("stored @pooled count=%d != fresh count(*)=%d", stored, fresh)
	}
}

func TestApplyIngestRecoverySchedulesNothing(t *testing.T) {
	reset(t)
	s := newStore(t)
	ctx := context.Background()
	seedParam(t, v1.Curve_CURVE_SECP256K1, v1.Algo_ALGO_ECDSA, 2)
	pubkey := []byte("pubkey-recovery")
	keyID := keyIDOf(t, s, pubkey)
	recSigs := []pgstore.SignatureRef{
		{R: testScalarBytes(9001), MsgHash: testScalarBytes(9002)},
		{R: testScalarBytes(9003), MsgHash: testScalarBytes(9004)},
	}
	_, recoveredNow, err := ingestAndDrain(t, s, ctx, pgstore.IngestUpdate{
		Pubkey: pubkey, KeyID: keyID, Source: testSource,
		Curve: v1.Curve_CURVE_SECP256K1, Algo: v1.Algo_ALGO_ECDSA,
		Sigs: realECDSASigs(t, 2), Recovered: []byte("recovered-key"),
		RecoveredCause: pgstore.CauseDupNonce,
		ExhibitedClasses: []pgstore.ClassFinding{{
			Class: pgstore.BreakClassFor(pgstore.CauseDupNonce), Sigs: recSigs,
		}},
	})
	if err != nil {
		t.Fatalf("ApplyIngest recovery: %v", err)
	}
	if !recoveredNow {
		t.Fatal("ingest must report the recovery transition")
	}
	_, _, status, recovered := keyRow(t, pubkey)
	if status != 2 {
		t.Fatalf("status = %d, want 2 (BROKEN)", status)
	}
	if string(recovered) != "recovered-key" {
		t.Fatalf("recovered key = %q, want recovered-key", recovered)
	}
	wantClass := int(pgstore.BreakClassFor(pgstore.CauseDupNonce))
	if got := replaySigRefs(t, keyBreakReplay(t, pubkey, wantClass)); len(got) != 2 {
		t.Fatalf("replay signatures = %d, want 2 (provenance recorded)", len(got))
	}
	if jobs := dispatchedJobs(t, pubkey); len(jobs) != 0 {
		t.Fatalf("recovery wrote %d outbox jobs, want 0", len(jobs))
	}
}
