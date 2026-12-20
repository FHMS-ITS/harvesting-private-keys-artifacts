package schedule

import (
	"context"
	"fmt"
	"os"
	"slices"
	"testing"

	"github.com/jackc/pgx/v5/pgxpool"
	"google.golang.org/protobuf/proto"

	"bn/internal/dbtest"
	pgmig "bn/internal/migrations/pg"
	"bn/internal/pgstore"
	"bn/internal/registry"
	"bn/internal/testsig"
	"bn/internal/window"
	v1 "bn/schemas/gen/go/biased_nonces/v1"
)

var pool *pgxpool.Pool

var testRegistry *registry.Registry

func newTestStore() *pgstore.Store {
	st := pgstore.New(pool)
	st.UseNonceRegistry(testRegistry)
	return st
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
	pool = p

	regDir, err := os.MkdirTemp("", "bn-registry-schedule-test")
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

const (
	integSource = "src"
	secp        = v1.Curve_CURVE_SECP256K1
	ecdsa       = v1.Algo_ALGO_ECDSA
)

var ingestSeq int64

func resetInteg(t *testing.T) {
	t.Helper()
	ctx := context.Background()
	for _, tbl := range []string{
		"bn.schedule_cursor", "bn.attack_targeting", "bn.attack_targeting_log",
		"bn.pending_schedule", "bn.keys",
		"bn.signatures", "bn.pubkeys", "bn.attack_params",
	} {
		if _, err := pool.Exec(ctx, "TRUNCATE "+tbl+" CASCADE"); err != nil {
			t.Fatalf("reset %s: %v", tbl, err)
		}
	}
	if err := testRegistry.DeleteAll(); err != nil {
		t.Fatalf("reset nonce registry: %v", err)
	}
	if _, err := pool.Exec(ctx,
		"INSERT INTO bn.sources (source, normalized) VALUES ($1, false) ON CONFLICT (source) DO NOTHING",
		integSource); err != nil {
		t.Fatalf("register source: %v", err)
	}
}

func seedParamN(t *testing.T, n int) {
	t.Helper()
	if _, err := pool.Exec(context.Background(), `
		INSERT INTO bn.attack_params
		  (curve, algo, bias_type, bias_position, bias_size, signature_count,
		   reduction, eliminate_alpha, normalized)
		VALUES (1,1,1,1,128,$1,'flatter',true,false)`, n); err != nil {
		t.Fatalf("seed param N=%d: %v", n, err)
	}
}

func enableMode(t *testing.T, s *pgstore.Store, source string, plan pgstore.WindowPlan) {
	t.Helper()
	if err := s.SetTargetingBatch(context.Background(),
		[]string{source}, []string{"zero"}, []string{"prefix"}, true, "", plan); err != nil {
		t.Fatalf("enable %s: %v", source, err)
	}
	if err := s.RefreshTargeting(context.Background()); err != nil {
		t.Fatalf("refresh targeting: %v", err)
	}
}

func bulkLoad(t *testing.T, s *pgstore.Store, pubkey []byte, n int) int64 {
	t.Helper()
	ctx := context.Background()
	keyID, err := s.GetOrCreateKeyID(ctx, pubkey, secp, ecdsa)
	if err != nil {
		t.Fatalf("GetOrCreateKeyID: %v", err)
	}
	raw := testsig.ECDSA(t, n)
	sigs := make([]pgstore.SigInsert, n)
	for i, sg := range raw {
		ingestSeq++
		sigs[i] = pgstore.SigInsert{R: sg.R, S: sg.S, MsgHash: sg.MsgHash, IngestSeq: ingestSeq}
	}
	if _, err := s.ApplyIngest(ctx, pgstore.IngestUpdate{
		Pubkey: pubkey, KeyID: keyID, Source: integSource,
		Curve: secp, Algo: ecdsa, Sigs: sigs,
	}); err != nil {
		t.Fatalf("bulk ApplyIngest: %v", err)
	}
	return keyID
}

func bulkLoadSrc(t *testing.T, s *pgstore.Store, pubkey []byte, n int, source string) int64 {
	t.Helper()
	ctx := context.Background()
	keyID, err := s.GetOrCreateKeyID(ctx, pubkey, secp, ecdsa)
	if err != nil {
		t.Fatalf("GetOrCreateKeyID: %v", err)
	}
	raw := testsig.ECDSA(t, n)
	sigs := make([]pgstore.SigInsert, n)
	for i, sg := range raw {
		ingestSeq++
		sigs[i] = pgstore.SigInsert{R: sg.R, S: sg.S, MsgHash: sg.MsgHash, IngestSeq: ingestSeq}
	}
	if _, err := s.ApplyIngest(ctx, pgstore.IngestUpdate{
		Pubkey: pubkey, KeyID: keyID, Source: source,
		Curve: secp, Algo: ecdsa, Sigs: sigs,
	}); err != nil {
		t.Fatalf("bulk ApplyIngest %s: %v", source, err)
	}
	return keyID
}

func TestListBackfillKeysSparseAmongDominantSameCurve(t *testing.T) {
	resetInteg(t)
	ctx := context.Background()
	s := newTestStore()
	for _, src := range []string{"dom", "sparse"} {
		if _, err := pool.Exec(ctx,
			"INSERT INTO bn.sources (source, normalized) VALUES ($1, false) ON CONFLICT (source) DO NOTHING", src); err != nil {
			t.Fatalf("register %s: %v", src, err)
		}
	}
	if _, err := pool.Exec(ctx,
		"CREATE INDEX IF NOT EXISTS idx_pubkeys_sched ON bn.pubkeys (curve, algo, key_id) INCLUDE (pubkey)"); err != nil {
		t.Fatalf("create pubkeys index: %v", err)
	}
	var sparseIDs []int64
	for i := 0; i < 40; i++ {
		if i%4 == 3 {
			sparseIDs = append(sparseIDs, bulkLoadSrc(t, s, []byte(fmt.Sprintf("sparse-%02d", i)), 2, "sparse"))
		} else {
			bulkLoadSrc(t, s, []byte(fmt.Sprintf("dom-%02d", i)), 2, "dom")
		}
	}
	list, err := s.ListBackfillKeys(ctx, secp, ecdsa, "sparse", 0, 0, nil)
	if err != nil {
		t.Fatalf("ListBackfillKeys sparse: %v", err)
	}
	gotIDs := make([]int64, len(list))
	for i, kt := range list {
		gotIDs[i] = kt.KeyID
	}
	if !slices.Equal(gotIDs, sparseIDs) {
		t.Fatalf("sparse page = %v, want exactly the sparse population in key_id order %v (dominant excluded)", gotIDs, sparseIDs)
	}
	rest, err := s.ListBackfillKeys(ctx, secp, ecdsa, "sparse", sparseIDs[4], 0, nil)
	if err != nil {
		t.Fatalf("ListBackfillKeys resume: %v", err)
	}
	restIDs := make([]int64, len(rest))
	for i, kt := range rest {
		restIDs[i] = kt.KeyID
	}
	if !slices.Equal(restIDs, sparseIDs[5:]) {
		t.Fatalf("resume after key_id %d = %v, want %v", sparseIDs[4], restIDs, sparseIDs[5:])
	}
}

type capturePub struct{ jobs []*v1.AttackJob }

func (p *capturePub) PublishBatch(_ context.Context, payloads [][]byte) error {
	for _, payload := range payloads {
		var b v1.AttackJobBatch
		if err := proto.Unmarshal(payload, &b); err != nil {
			return err
		}
		p.jobs = append(p.jobs, b.Jobs...)
	}
	return nil
}

func windowsByKey(jobs []*v1.AttackJob) map[string]int {
	out := map[string]int{}
	for _, j := range jobs {
		for _, p := range j.Params {
			out[string(j.Pubkey)] += len(p.WindowOffsets)
		}
	}
	return out
}

func integOpts() Options {
	return Options{Curve: secp, Algo: ecdsa, Source: integSource, JobsPerMessage: 32, BatchBudgetUs: 120_000_000}
}

func TestScheduleIntegrationWindowedDirectPublish(t *testing.T) {
	resetInteg(t)
	ctx := context.Background()
	s := newTestStore()
	seedParamN(t, 4)

	pubkeys := [][]byte{[]byte("pubkey-A"), []byte("pubkey-B"), []byte("pubkey-C")}
	for _, pk := range pubkeys {
		bulkLoad(t, s, pk, 7)
	}

	enableMode(t, s, integSource, pgstore.WindowPlan{Mode: window.Slide})
	pub := &capturePub{}
	res, err := Run(ctx, s, []Publisher{pub}, integOpts())
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if res.KeysScanned != 3 {
		t.Fatalf("scanned %d keys, want 3", res.KeysScanned)
	}
	perKey := windowsByKey(pub.jobs)
	if len(perKey) != 3 {
		t.Fatalf("published jobs cover %d keys, want 3", len(perKey))
	}
	for pk, w := range perKey {
		if w != 4 {
			t.Errorf("key %q got %d windows, want 4 (slide over count 7, N=4)", pk, w)
		}
	}
	for _, j := range pub.jobs {
		if len(j.Params) != 1 {
			t.Fatalf("windowed job carries %d params, want exactly 1", len(j.Params))
		}
		if len(j.Params[0].WindowOffsets) == 0 {
			t.Fatal("published a NON-windowed job; every schedule job must be windowed")
		}
		if j.Params[0].BiasType != v1.BiasType_BIAS_TYPE_ZERO || j.Params[0].BiasPosition != 1 {
			t.Fatalf("scheduled a non-zero-prefix cell (type=%v pos=%d); targeting gate leaked", j.Params[0].BiasType, j.Params[0].BiasPosition)
		}
		if len(j.Signatures) == 0 {
			t.Fatal("windowed job embeds no signatures")
		}
	}
	rerun := &capturePub{}
	res2, err := Run(ctx, s, []Publisher{rerun}, integOpts())
	if err != nil {
		t.Fatalf("re-run: %v", err)
	}
	if !res2.FullyScheduled || len(rerun.jobs) != 0 {
		t.Fatalf("re-run = %+v (published %d), want FullyScheduled no-op", res2, len(rerun.jobs))
	}
}

func TestScheduleIntegrationBundlesCellsIntoSharedPoolJob(t *testing.T) {
	resetInteg(t)
	ctx := context.Background()
	s := newTestStore()
	seedParamN(t, 4)
	if _, err := pool.Exec(ctx, `
		INSERT INTO bn.attack_params
		  (curve, algo, bias_type, bias_position, bias_size, signature_count, reduction, eliminate_alpha, normalized)
		VALUES (1,1,1,2,128,4,'flatter',true,false)`); err != nil {
		t.Fatalf("seed zero-suffix param: %v", err)
	}
	pubkey := []byte("pubkey-bundle")
	bulkLoad(t, s, pubkey, 7)

	if err := s.SetTargetingBatch(ctx, []string{integSource}, []string{"zero"}, []string{"prefix"},
		true, "", pgstore.WindowPlan{Mode: window.Slide}); err != nil {
		t.Fatalf("enable prefix slide: %v", err)
	}
	if err := s.SetTargetingBatch(ctx, []string{integSource}, []string{"zero"}, []string{"suffix"},
		true, "", pgstore.WindowPlan{Mode: window.Slide}); err != nil {
		t.Fatalf("enable suffix slide: %v", err)
	}
	if err := s.RefreshTargeting(ctx); err != nil {
		t.Fatalf("refresh targeting: %v", err)
	}

	pub := &capturePub{}
	res, err := Run(ctx, s, []Publisher{pub}, integOpts())
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if res.CellsScheduled != 2 {
		t.Fatalf("CellsScheduled = %d, want 2 (prefix + suffix)", res.CellsScheduled)
	}
	if len(pub.jobs) != 1 {
		t.Fatalf("published %d jobs, want 1 shared-pool job bundling both cells (C→1)", len(pub.jobs))
	}
	j := pub.jobs[0]
	if len(j.Params) != 2 {
		t.Fatalf("shared-pool job carries %d params, want 2 (both cells)", len(j.Params))
	}
	if len(j.Signatures) != 7 {
		t.Fatalf("shared-pool job embeds %d signatures, want the 7-signature union band embedded once", len(j.Signatures))
	}
	positions := map[int32]int{}
	for _, p := range j.Params {
		if len(p.WindowOffsets) != 4 {
			t.Errorf("cell pos=%d has %d window offsets, want 4 (slide over count 7, N=4)", p.BiasPosition, len(p.WindowOffsets))
		}
		positions[p.BiasPosition]++
		for _, off := range p.WindowOffsets {
			if int(off)+4 > len(j.Signatures) {
				t.Fatalf("cell pos=%d window offset %d + N=4 overruns the %d-signature shared pool", p.BiasPosition, off, len(j.Signatures))
			}
		}
	}
	if positions[1] != 1 || positions[2] != 1 {
		t.Fatalf("bundled cells = %v, want one zero-prefix (1) and one zero-suffix (2)", positions)
	}
}

func TestScheduleRejectsUnknownSource(t *testing.T) {
	resetInteg(t)
	s := newTestStore()
	opts := integOpts()
	opts.Source = "does-not-exist"
	if _, err := Run(context.Background(), s, []Publisher{&capturePub{}}, opts); err == nil {
		t.Fatal("Run with an unregistered --source returned nil; want a loud error")
	}
}

func TestScheduleResumeDropsNoWindow(t *testing.T) {
	resetInteg(t)
	ctx := context.Background()
	s := newTestStore()
	seedParamN(t, 4)
	pubkeys := [][]byte{[]byte("pubkey-1"), []byte("pubkey-2"), []byte("pubkey-3")}
	for _, pk := range pubkeys {
		bulkLoad(t, s, pk, 7)
	}
	enableMode(t, s, integSource, pgstore.WindowPlan{Mode: window.Slide})

	first := &capturePub{}
	opts := integOpts()
	opts.Limit = 2
	res1, err := Run(ctx, s, []Publisher{first}, opts)
	if err != nil {
		t.Fatalf("first run: %v", err)
	}
	if res1.KeysScanned != 2 {
		t.Fatalf("first run scanned %d keys, want 2 (--limit 2)", res1.KeysScanned)
	}

	second := &capturePub{}
	res2, err := Run(ctx, s, []Publisher{second}, integOpts())
	if err != nil {
		t.Fatalf("resume run: %v", err)
	}
	if res2.KeysScanned != 1 {
		t.Fatalf("resume scanned %d keys, want 1 (the remaining key)", res2.KeysScanned)
	}

	total := windowsByKey(append(append([]*v1.AttackJob{}, first.jobs...), second.jobs...))
	if len(total) != 3 {
		t.Fatalf("resume coverage spans %d keys, want 3 (no key dropped)", len(total))
	}
	for _, pk := range pubkeys {
		if total[string(pk)] != 4 {
			t.Errorf("key %q scheduled %d windows across the interrupt, want 4 (complete slide, none dropped)", pk, total[string(pk)])
		}
	}
	third := &capturePub{}
	res3, err := Run(ctx, s, []Publisher{third}, integOpts())
	if err != nil {
		t.Fatalf("third run: %v", err)
	}
	if !res3.FullyScheduled || len(third.jobs) != 0 {
		t.Fatalf("third run = %+v (published %d), want FullyScheduled no-op", res3, len(third.jobs))
	}
}

func TestScheduleModeReadAndReset(t *testing.T) {
	resetInteg(t)
	ctx := context.Background()
	s := newTestStore()
	seedParamN(t, 4)
	pubkey := []byte("pubkey-mode")
	bulkLoad(t, s, pubkey, 8)

	enableMode(t, s, integSource, pgstore.WindowPlan{Mode: window.Tile})
	tilePub := &capturePub{}
	if _, err := Run(ctx, s, []Publisher{tilePub}, integOpts()); err != nil {
		t.Fatalf("tile run: %v", err)
	}
	if got := windowsByKey(tilePub.jobs)[string(pubkey)]; got != 2 {
		t.Fatalf("tile scheduled %d windows, want 2 (disjoint over count 8)", got)
	}

	enableMode(t, s, integSource, pgstore.WindowPlan{Mode: window.Slide})
	noop := &capturePub{}
	res, err := Run(ctx, s, []Publisher{noop}, integOpts())
	if err != nil {
		t.Fatalf("post-change run: %v", err)
	}
	if !res.FullyScheduled || len(noop.jobs) != 0 {
		t.Fatalf("mode change without --reset published %d jobs (result %+v); want a loud no-op", len(noop.jobs), res)
	}

	resetPub := &capturePub{}
	opts := integOpts()
	opts.Reset = true
	if _, err := Run(ctx, s, []Publisher{resetPub}, opts); err != nil {
		t.Fatalf("reset run: %v", err)
	}
	if got := windowsByKey(resetPub.jobs)[string(pubkey)]; got != 5 {
		t.Fatalf("reset scheduled %d windows, want 5 (slide over count 8)", got)
	}
}

func TestBackfillKeysEstimateAndList(t *testing.T) {
	resetInteg(t)
	ctx := context.Background()
	s := newTestStore()

	pubkeys := [][]byte{[]byte("ck-A"), []byte("ck-B"), []byte("ck-C")}
	var ids []int64
	for _, pk := range pubkeys {
		ids = append(ids, bulkLoad(t, s, pk, 3))
	}

	if _, err := pool.Exec(ctx,
		`INSERT INTO bn.sources (source, normalized) VALUES ('other-src', false) ON CONFLICT (source) DO NOTHING`); err != nil {
		t.Fatalf("register other-src: %v", err)
	}
	decoy := func(pk []byte, set string) {
		t.Helper()
		bulkLoad(t, s, pk, 2)
		if _, err := pool.Exec(ctx,
			"UPDATE bn.keys SET "+set+" WHERE pubkey=$1 AND source=$2", pk, integSource); err != nil {
			t.Fatalf("decoy %q: %v", set, err)
		}
	}
	decoy([]byte("ck-inactive"), "status = 2")
	decoy([]byte("ck-zerosig"), "signature_count = 0")
	decoy([]byte("ck-othercurve"), "curve = 2")
	decoy([]byte("ck-otheralgo"), "algo = 2")
	decoy([]byte("ck-othersource"), "source = 'other-src'")

	list, err := s.ListBackfillKeys(ctx, secp, ecdsa, integSource, 0, 0, nil)
	if err != nil {
		t.Fatalf("ListBackfillKeys: %v", err)
	}
	if len(list) != len(pubkeys) {
		t.Fatalf("ListBackfillKeys from 0 = %d keys, want %d (decoys must be excluded)", len(list), len(pubkeys))
	}

	if _, err := pool.Exec(ctx, "ANALYZE bn.keys, bn.pubkeys"); err != nil {
		t.Fatalf("ANALYZE: %v", err)
	}
	estFromZero, err := s.EstimateBackfillKeys(ctx, secp, ecdsa, integSource, 0, nil)
	if err != nil {
		t.Fatalf("EstimateBackfillKeys(0): %v", err)
	}
	if estFromZero < 1 {
		t.Fatalf("EstimateBackfillKeys from 0 = %d, want >= 1 for a populated axis", estFromZero)
	}
	estPastEnd, err := s.EstimateBackfillKeys(ctx, secp, ecdsa, integSource, ids[len(ids)-1], nil)
	if err != nil {
		t.Fatalf("EstimateBackfillKeys(past-end): %v", err)
	}
	if estPastEnd > estFromZero {
		t.Fatalf("estimate past the last key (%d) exceeds estimate from zero (%d); want non-increasing", estPastEnd, estFromZero)
	}
	estFiltered, err := s.EstimateBackfillKeys(ctx, secp, ecdsa, integSource, 0, pubkeys[:1])
	if err != nil {
		t.Fatalf("EstimateBackfillKeys(pubkey-filtered): %v", err)
	}
	if estFiltered < 1 {
		t.Fatalf("pubkey-filtered estimate = %d, want >= 1", estFiltered)
	}
	if _, err := s.EstimateBackfillKeys(ctx, secp, ecdsa, "", 0, nil); err == nil {
		t.Fatalf("EstimateBackfillKeys with empty source must fail loud")
	}
}
