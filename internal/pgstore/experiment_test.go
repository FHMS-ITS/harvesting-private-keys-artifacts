package pgstore_test

import (
	"context"
	"testing"

	"google.golang.org/protobuf/proto"

	"bn/internal/outbox"
	"bn/internal/pgstore"
	"bn/internal/window"
	v1 "bn/schemas/gen/go/biased_nonces/v1"
)

func firstJobInBatch(t *testing.T, envelope []byte) *v1.AttackJob {
	t.Helper()
	var b v1.AttackJobBatch
	if err := proto.Unmarshal(envelope, &b); err != nil {
		t.Fatalf("decode AttackJobBatch: %v", err)
	}
	if len(b.Jobs) != 1 {
		t.Fatalf("AttackJobBatch has %d jobs, want 1", len(b.Jobs))
	}
	return b.Jobs[0]
}

func publishedWindowEnds(t *testing.T, payload []byte, sigs []pgstore.SigInsert) []int64 {
	t.Helper()
	aj := firstJobInBatch(t, payload)
	if len(aj.Params) != 1 {
		t.Fatalf("windowed job has %d params, want 1", len(aj.Params))
	}
	if len(aj.Params[0].WindowOffsets) == 0 {
		t.Fatal("published job carries no window plan (not windowed)")
	}
	n := int(aj.Params[0].SignatureCount)
	seqByContent := map[string]int64{}
	for _, s := range sigs {
		seqByContent[string(s.R)+"|"+string(s.S)+"|"+string(s.MsgHash)] = s.IngestSeq
	}
	out := make([]int64, 0, len(aj.Params[0].WindowOffsets))
	for _, off := range aj.Params[0].WindowOffsets {
		end := int(off) + n - 1
		if end >= len(aj.Signatures) {
			t.Fatalf("window end offset %d out of range (%d embedded sigs)", end, len(aj.Signatures))
		}
		es := aj.Signatures[end]
		seq, ok := seqByContent[string(es.R)+"|"+string(es.S)+"|"+string(es.MsgHash)]
		if !ok {
			t.Fatalf("embedded window-end sig at offset %d is not among the seeded signatures", end)
		}
		out = append(out, seq)
	}
	return out
}

func expParam(biasType, biasPos int16, biasSize, count int) outbox.Param {
	return outbox.Param{
		BiasType: biasType, BiasPosition: biasPos, BiasSize: biasSize, SignatureCount: count,
		Reduction: "flatter", ReductionParams: []byte(`{}`),
	}
}

func markKeyRecovered(t *testing.T, pubkey []byte, source string, recovered []byte) {
	t.Helper()
	if _, err := pool.Exec(context.Background(), `
		INSERT INTO bn.keys
		  (pubkey, source, curve, algo, signature_count, last_scheduled_signature_count, status, recovered_private_key)
		VALUES ($1,$2,1,1,33,33,2,$3)
		ON CONFLICT (pubkey, source) DO UPDATE
		  SET status=2, recovered_private_key=EXCLUDED.recovered_private_key`,
		pubkey, source, recovered); err != nil {
		t.Fatalf("markKeyRecovered: %v", err)
	}
}

func seedKey(t *testing.T, pubkey []byte, curve v1.Curve, algo v1.Algo, source string, count, status int) {
	t.Helper()
	if _, err := pool.Exec(context.Background(),
		`INSERT INTO bn.pubkeys (pubkey, curve, algo) VALUES ($1,$2,$3) ON CONFLICT (pubkey) DO NOTHING`,
		pubkey, int16(curve), int16(algo)); err != nil {
		t.Fatalf("seedKey pubkeys: %v", err)
	}
	if _, err := pool.Exec(context.Background(),
		`INSERT INTO bn.keys (pubkey, source, curve, algo, signature_count, last_scheduled_signature_count, status)
		 VALUES ($1,$2,$3,$4,$5::bigint,$5::int,$6)`,
		pubkey, source, int16(curve), int16(algo), count, status); err != nil {
		t.Fatalf("seedKey keys: %v", err)
	}
}

func TestApplyIngestSchedulesRegardlessOfPriorAttempt(t *testing.T) {
	reset(t)
	s := newStore(t)
	pubkey := []byte("exp-dedup-key")

	col12 := seedGridColumn(t, 12, 3, 7)
	seedGridColumn(t, 10, 5, 7)
	seedGridColumn(t, 8, 7, 7)

	crossings, _, err := applyDelta(t, s, pgstore.IngestUpdate{
		Pubkey: pubkey, Source: testSource,
		Curve: v1.Curve_CURVE_SECP256K1, Algo: v1.Algo_ALGO_ECDSA,
	}, 7)
	if err != nil {
		t.Fatalf("ApplyIngest: %v", err)
	}

	if crossings["zero_prefix"] != 3 {
		t.Fatalf("newly-crossed = %v, want zero_prefix:3 (pre-attempted cell not filtered)", crossings)
	}

	rows := dispatchedWindowRows(t, pubkey)
	if len(rows) != 3 {
		t.Fatalf("want 3 windowed rows (biases 12,10,8 — the windowed emit is attempt-skip-exempt), got %d", len(rows))
	}
	haveBias12 := false
	for _, wr := range rows {
		if wr.paramIDs[0] == col12[3] {
			haveBias12 = true
		}
	}
	if !haveBias12 {
		t.Error("pre-attempted bias-12 must STILL get a windowed row (the dispatcher re-schedules regardless of the attempt ledger)")
	}
	if _, watermark, _, _ := keyRow(t, pubkey); watermark != 7 {
		t.Errorf("watermark=%d, want 7 (the dispatcher advances it)", watermark)
	}
}

func TestListActiveKeys(t *testing.T) {
	reset(t)
	s := newBareStore()
	ctx := context.Background()

	hit1 := []byte("active-hi-1")
	hit2 := []byte("active-hi-2")
	seedKey(t, hit1, v1.Curve_CURVE_SECP256K1, v1.Algo_ALGO_ECDSA, testSource, 100, 1)
	seedKey(t, hit2, v1.Curve_CURVE_SECP256K1, v1.Algo_ALGO_ECDSA, testSource, 64, 1)
	seedKey(t, []byte("low-count"), v1.Curve_CURVE_SECP256K1, v1.Algo_ALGO_ECDSA, testSource, 10, 1)
	seedKey(t, []byte("broken"), v1.Curve_CURVE_SECP256K1, v1.Algo_ALGO_ECDSA, testSource, 100, 2)
	seedKey(t, []byte("wrong-source"), v1.Curve_CURVE_SECP256K1, v1.Algo_ALGO_ECDSA, "ethereum", 100, 1)
	seedKey(t, []byte("wrong-algo"), v1.Curve_CURVE_SECP256K1, v1.Algo_ALGO_SCHNORR, testSource, 100, 1)

	got, err := s.ListActiveKeys(ctx, v1.Curve_CURVE_SECP256K1, v1.Algo_ALGO_ECDSA, testSource, 64, 0, nil)
	if err != nil {
		t.Fatalf("ListActiveKeys: %v", err)
	}
	if len(got) != 2 {
		t.Fatalf("want 2 active keys (>=64 sigs, ecdsa, testSource), got %d: %+v", len(got), got)
	}
	for _, kt := range got {
		if kt.KeyID == 0 || kt.SignatureCount < 64 {
			t.Errorf("bad target %+v (key_id must be resolved, count>=64)", kt)
		}
	}
	if lim, err := s.ListActiveKeys(ctx, v1.Curve_CURVE_SECP256K1, v1.Algo_ALGO_ECDSA, testSource, 64, 1, nil); err != nil || len(lim) != 1 {
		t.Fatalf("--limit 1 => %d keys (%v)", len(lim), err)
	}
	only, err := s.ListActiveKeys(ctx, v1.Curve_CURVE_SECP256K1, v1.Algo_ALGO_ECDSA, testSource, 64, 0, [][]byte{hit2})
	if err != nil || len(only) != 1 || string(only[0].Pubkey) != string(hit2) {
		t.Fatalf("--pubkey hit2 => %+v (%v)", only, err)
	}
}

func TestExperimentLifecycle(t *testing.T) {
	reset(t)
	s := newBareStore()
	ctx := context.Background()
	pubkey := []byte("exp-life-key")
	keyID := keyIDOf(t, s, pubkey)
	seedSourceSigs(t, keyID, testSource, 33)

	id, err := s.CreateExperiment(ctx, "mid-offset-probe", []byte(`{"type":"common","position":"offset"}`))
	if err != nil {
		t.Fatalf("CreateExperiment: %v", err)
	}
	if _, err := s.CreateExperiment(ctx, "mid-offset-probe", []byte(`{}`)); err == nil {
		t.Error("duplicate experiment name must fail loud")
	}

	won := expParam(2, 1128, 12, 33)
	lost := expParam(2, 1128, 16, 25)
	jobID, payload, err := s.EnqueueExperimentJob(ctx, id, pubkey, keyID,
		v1.Curve_CURVE_SECP256K1, v1.Algo_ALGO_ECDSA, testSource, []outbox.Param{won, lost})
	if err != nil {
		t.Fatalf("EnqueueExperimentJob: %v", err)
	}

	built := firstJobInBatch(t, payload)
	if len(built.Params) != 2 {
		t.Fatalf("built job params = %d, want 2", len(built.Params))
	}
	if len(built.Signatures) == 0 {
		t.Fatal("built job embeds no signatures")
	}
	for i, p := range built.Params {
		if len(p.WindowOffsets) != 1 || p.WindowOffsets[0] != 0 ||
			len(p.WindowIngestOffsets) != 1 || p.WindowIngestOffsets[0] != 0 {
			t.Fatalf("oldest-N param %d window plan = offsets %v ingest %v, want [0]/[0]", i, p.WindowOffsets, p.WindowIngestOffsets)
		}
	}
	if st, err := s.ExperimentStatusByName(ctx, "mid-offset-probe"); err != nil || st.Jobs != 1 {
		t.Fatalf("post-enqueue status jobs=%d (%v), want 1", st.Jobs, err)
	}

	priv := []byte("recovered-priv-key")
	markKeyRecovered(t, pubkey, testSource, priv)

	st, err := s.ExperimentStatusByName(ctx, "mid-offset-probe")
	if err != nil {
		t.Fatalf("ExperimentStatusByName: %v", err)
	}
	if st.Jobs != 1 {
		t.Errorf("jobs=%d, want 1", st.Jobs)
	}
	if len(st.Recovered) != 1 || string(st.Recovered[0].PrivKey) != string(priv) {
		t.Fatalf("recovered=%+v, want one key %q (the campaign's recovered target)", st.Recovered, priv)
	}

	jobIDs, err := s.ExperimentJobIDs(ctx, id)
	if err != nil {
		t.Fatalf("ExperimentJobIDs: %v", err)
	}
	if len(jobIDs) != 1 || jobIDs[0].String() != jobID {
		t.Errorf("job ids = %v, want [%s]", jobIDs, jobID)
	}

	all, err := s.ListExperiments(ctx)
	if err != nil || len(all) == 0 {
		t.Fatalf("ListExperiments: %v", err)
	}
	found := false
	for _, e := range all {
		if e.Name == "mid-offset-probe" {
			found = true
			if e.Jobs != 1 {
				t.Errorf("listed jobs=%d, want 1", e.Jobs)
			}
		}
	}
	if !found {
		t.Error("experiment not in list")
	}
}

func TestEnqueueExperimentWindowJobsEmitsWindowedRows(t *testing.T) {
	reset(t)
	resetSigs(t)
	s := newBareStore()
	ctx := context.Background()
	pubkey := []byte("pubkey-exp-window")
	keyID := keyIDOf(t, s, pubkey)
	sigs := realECDSASigs(t, 8)
	if _, _, err := ingestAndDrain(t, s, ctx, pgstore.IngestUpdate{
		Pubkey: pubkey, KeyID: keyID, Source: testSource,
		Curve: v1.Curve_CURVE_SECP256K1, Algo: v1.Algo_ALGO_ECDSA, Sigs: sigs,
	}); err != nil {
		t.Fatalf("apply: %v", err)
	}
	expID, err := s.CreateExperiment(ctx, "exp-window-emit", []byte(`{}`))
	if err != nil {
		t.Fatalf("CreateExperiment: %v", err)
	}

	cell := expParam(1, 1, 128, 4)
	payloads, jobs, windows, err := s.EnqueueExperimentWindowJobs(ctx, expID, pubkey, keyID,
		v1.Curve_CURVE_SECP256K1, v1.Algo_ALGO_ECDSA, testSource, []outbox.Param{cell}, 8, pgstore.WindowPlan{Mode: window.Tile}, false)
	if err != nil {
		t.Fatalf("EnqueueExperimentWindowJobs: %v", err)
	}
	if jobs != 1 || windows != 2 {
		t.Fatalf("jobs/windows = %d/%d, want 1/2 (tile N=4 over count 8 → offsets 0,4)", jobs, windows)
	}

	if len(payloads) != 1 {
		t.Fatalf("built %d job payloads, want 1 windowed job", len(payloads))
	}
	wj := firstJobInBatch(t, payloads[0])
	if len(wj.Params) != 1 {
		t.Fatalf("windowed job params = %d, want 1 (a windowed job runs one cell)", len(wj.Params))
	}
	want := []int64{sigs[3].IngestSeq, sigs[7].IngestSeq}
	if got := publishedWindowEnds(t, payloads[0], sigs); !equalInt64Slice(got, want) {
		t.Fatalf("windowed job ends = %v, want disjoint ordinals 4,8 %v", got, want)
	}
	var links int
	if err := pool.QueryRow(ctx, "SELECT count(*) FROM bn.experiment_jobs WHERE experiment_id=$1", expID).Scan(&links); err != nil {
		t.Fatalf("count experiment_jobs: %v", err)
	}
	if links != 1 {
		t.Fatalf("experiment_jobs links = %d, want 1 (the windowed job is tracked for status)", links)
	}
}

func TestEnqueueExperimentWindowJobsDryRunWritesNothing(t *testing.T) {
	reset(t)
	resetSigs(t)
	s := newBareStore()
	ctx := context.Background()
	pubkey := []byte("pubkey-exp-window-dry")
	keyID := keyIDOf(t, s, pubkey)
	sigs := realECDSASigs(t, 8)
	if _, _, err := ingestAndDrain(t, s, ctx, pgstore.IngestUpdate{
		Pubkey: pubkey, KeyID: keyID, Source: testSource,
		Curve: v1.Curve_CURVE_SECP256K1, Algo: v1.Algo_ALGO_ECDSA, Sigs: sigs,
	}); err != nil {
		t.Fatalf("apply: %v", err)
	}
	cell := expParam(1, 1, 128, 4)
	payloads, jobs, windows, err := s.EnqueueExperimentWindowJobs(ctx, "", pubkey, keyID,
		v1.Curve_CURVE_SECP256K1, v1.Algo_ALGO_ECDSA, testSource, []outbox.Param{cell}, 8, pgstore.WindowPlan{Mode: window.Slide}, true)
	if err != nil {
		t.Fatalf("dry-run EnqueueExperimentWindowJobs: %v", err)
	}
	if jobs != 1 || windows != 5 {
		t.Fatalf("dry-run jobs/windows = %d/%d, want 1/5 (slide plan counted, not written)", jobs, windows)
	}
	if len(payloads) != 0 {
		t.Fatalf("dry run built %d job payloads, want 0", len(payloads))
	}
	var links int
	if err := pool.QueryRow(ctx, "SELECT count(*) FROM bn.experiment_jobs WHERE pubkey=$1", pubkey).Scan(&links); err != nil {
		t.Fatalf("count experiment_jobs: %v", err)
	}
	if links != 0 {
		t.Fatalf("dry run wrote %d experiment_jobs rows, want 0", links)
	}
}
