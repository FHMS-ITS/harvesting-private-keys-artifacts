package worker_test

import (
	"context"
	"errors"
	"log/slog"
	"os"
	"reflect"
	"sort"
	"testing"

	"github.com/prometheus/client_golang/prometheus"
	dto "github.com/prometheus/client_model/go"

	"bn/internal/cache"
	"bn/internal/curve"
	"bn/internal/ingest/worker"
	"bn/internal/pgstore"
	v1 "bn/schemas/gen/go/biased_nonces/v1"
)

type applyFailStore struct{ err error }

func (applyFailStore) GetOrCreateKeyIDInserted(context.Context, []byte, v1.Curve, v1.Algo) (int64, bool, error) {
	return 1, true, nil
}

func (f applyFailStore) ApplyIngestFast(context.Context, pgstore.IngestUpdate, bool) (bool, pgstore.RecoveryCause, bool, error) {
	return false, 0, false, f.err
}

func TestHandlePropagatesApplyIngestFailure(t *testing.T) {
	ctx := context.Background()

	sources := cache.NewSources(func(context.Context) (map[string]bool, error) {
		return map[string]bool{"src": false}, nil
	})
	if err := sources.Refresh(ctx); err != nil {
		t.Fatalf("sources refresh: %v", err)
	}
	log := slog.New(slog.NewTextHandler(os.Stderr, nil))
	w := worker.New(
		applyFailStore{err: errors.New("postgres unavailable")},
		sources, log, nil,
	)

	mc := curve.Secp256k1
	b := &v1.Bundle{
		Pubkey: testPubkey(mc, 20001), Curve: v1.Curve_CURVE_SECP256K1,
		Algo: v1.Algo_ALGO_ECDSA, Source: "src",
		Signatures: []*v1.Signature{testSig(mc, 20001, 20002, 20003), testSig(mc, 20001, 20004, 20005)},
	}
	rec := &deliveryRecorder{}
	d := fakeDelivery{body: marshal(t, b), rec: rec}
	if err := w.Run(ctx, closedDeliveries([]worker.Delivery{d}), 1, nil); err != nil {
		t.Fatalf("Run: %v", err)
	}
	if acks, nacks, requeued := rec.snapshot(); acks != 0 || nacks != 1 || requeued != 1 {
		t.Fatalf("acks/nacks/requeued = %d/%d/%d, want 0/1/1 (ApplyIngest failure must requeue)", acks, nacks, requeued)
	}
}

func TestHandleBumpsBundleAndSignatureCounters(t *testing.T) {
	ctx := context.Background()
	reg := prometheus.NewRegistry()
	m := worker.NewMetrics(reg)
	w := newWorkerWithMetrics(t, "src", m)

	seedParam(t, v1.Curve_CURVE_SECP256K1, v1.Algo_ALGO_ECDSA, 2)

	mc := curve.Secp256k1
	pubkey := testPubkey(mc, 21001)
	b := &v1.Bundle{
		Pubkey: pubkey, Curve: v1.Curve_CURVE_SECP256K1, Algo: v1.Algo_ALGO_ECDSA, Source: "src",
		Signatures: []*v1.Signature{testSig(mc, 21001, 21002, 21003), testSig(mc, 21001, 21004, 21005)},
	}
	if err := w.Handle(ctx, marshal(t, b)); err != nil {
		t.Fatalf("Handle: %v", err)
	}

	if v := workerCounterValue(t, reg, "bn_bundle_ingested_total", map[string]string{"source": "src"}); v != 1 {
		t.Errorf("bn_bundle_ingested_total = %v, want 1", v)
	}
	if v := workerCounterValue(t, reg, "bn_signature_ingested_total",
		map[string]string{"source": "src", "curve": "CURVE_SECP256K1", "algo": "ALGO_ECDSA"}); v != 2 {
		t.Errorf("bn_signature_ingested_total = %v, want 2", v)
	}
	if v := workerCounterValue(t, reg, "bn_ingest_path_total", map[string]string{"path": "slow"}); v != 1 {
		t.Errorf("bn_ingest_path_total{path=slow} = %v, want 1", v)
	}
}

func TestHandleBumpsKEqualDCounter(t *testing.T) {
	ctx := context.Background()
	reg := prometheus.NewRegistry()
	m := worker.NewMetrics(reg)
	w := newWorkerWithMetrics(t, "src", m)

	c := curve.Secp256k1
	d := testScalar(c, 22101)
	b := kEqualDBundle(c, "src", d, testScalar(c, 22102))
	if err := w.Handle(ctx, marshal(t, b)); err != nil {
		t.Fatalf("Handle: %v", err)
	}
	if v := workerCounterValue(t, reg, "bn_k_equals_d_recovered_total", map[string]string{}); v != 1 {
		t.Errorf("bn_k_equals_d_recovered_total = %v, want 1", v)
	}
}

func TestHandleBumpsDupNonceTransition(t *testing.T) {
	ctx := context.Background()
	reg := prometheus.NewRegistry()
	m := worker.NewMetrics(reg)
	w := newWorkerWithMetrics(t, "src", m)

	c := curve.Secp256k1
	b := dupNonceBundle(c, "src", testScalar(c, 23101), testScalar(c, 23102), testScalar(c, 23103), testScalar(c, 23104))
	if err := w.Handle(ctx, marshal(t, b)); err != nil {
		t.Fatalf("Handle: %v", err)
	}
	if v := workerCounterValue(t, reg, "bn_keys_status_transition_total",
		map[string]string{"from": "active", "to": "broken_dupnonce"}); v != 1 {
		t.Errorf("bn_keys_status_transition_total{active,broken_dupnonce} = %v, want 1", v)
	}
}

func TestHandleDupNonceTransitionCountedOncePerRedelivery(t *testing.T) {
	ctx := context.Background()
	reg := prometheus.NewRegistry()
	m := worker.NewMetrics(reg)
	w := newWorkerWithMetrics(t, "src", m)

	c := curve.Secp256k1
	b := dupNonceBundle(c, "src", testScalar(c, 23201), testScalar(c, 23202), testScalar(c, 23203), testScalar(c, 23204))
	body := marshal(t, b)
	for i := 0; i < 2; i++ {
		if err := w.Handle(ctx, body); err != nil {
			t.Fatalf("Handle delivery %d: %v", i, err)
		}
	}
	if v := workerCounterValue(t, reg, "bn_keys_status_transition_total",
		map[string]string{"from": "active", "to": "broken_dupnonce"}); v != 1 {
		t.Errorf("bn_keys_status_transition_total{active,broken_dupnonce} = %v, want 1 (counted once across re-delivery)", v)
	}
}

func TestHandleKEqualDCountedOncePerRedelivery(t *testing.T) {
	ctx := context.Background()
	reg := prometheus.NewRegistry()
	m := worker.NewMetrics(reg)
	w := newWorkerWithMetrics(t, "src", m)

	c := curve.Secp256k1
	d := testScalar(c, 22301)
	b := kEqualDBundle(c, "src", d, testScalar(c, 22302))
	body := marshal(t, b)
	for i := 0; i < 2; i++ {
		if err := w.Handle(ctx, body); err != nil {
			t.Fatalf("Handle delivery %d: %v", i, err)
		}
	}
	if v := workerCounterValue(t, reg, "bn_k_equals_d_recovered_total", map[string]string{}); v != 1 {
		t.Errorf("bn_k_equals_d_recovered_total = %v, want 1 (counted once across re-delivery)", v)
	}
}

func newWorkerWithMetrics(t *testing.T, source string, m *worker.Metrics) *worker.Worker {
	t.Helper()
	ctx := context.Background()
	for _, tbl := range []string{"bn.key_break_class", "bn.keys", "bn.signatures", "bn.pubkeys", "bn.attack_params", "bn.sources"} {
		if _, err := pool.Exec(ctx, "TRUNCATE "+tbl+" CASCADE"); err != nil {
			t.Fatalf("reset %s: %v", tbl, err)
		}
	}
	if _, err := pool.Exec(ctx,
		"INSERT INTO bn.sources (source, normalized) VALUES ($1, false)", source); err != nil {
		t.Fatalf("seed source: %v", err)
	}
	pg := newTestStore()
	enableAllTargeting(t, pg, source)
	sources := cache.NewSources(pg.LoadSources)
	if err := sources.Refresh(ctx); err != nil {
		t.Fatalf("sources refresh: %v", err)
	}
	return worker.New(pg, sources, slog.New(slog.NewTextHandler(os.Stderr, nil)), m)
}

func workerCounterValue(t *testing.T, reg *prometheus.Registry, name string, labels map[string]string) float64 {
	t.Helper()
	mfs, err := reg.Gather()
	if err != nil {
		t.Fatalf("gather: %v", err)
	}
	for _, mf := range mfs {
		if mf.GetName() != name {
			continue
		}
		for _, mt := range mf.GetMetric() {
			if labelsMatch(mt.GetLabel(), labels) {
				return mt.GetCounter().GetValue()
			}
		}
	}
	t.Fatalf("metric %q with labels %v not found", name, labels)
	return 0
}

func labelsMatch(got []*dto.LabelPair, want map[string]string) bool {
	if len(got) != len(want) {
		return false
	}
	for _, lp := range got {
		if want[lp.GetName()] != lp.GetValue() {
			return false
		}
	}
	return true
}

func TestMetricInventoryAndCardinality(t *testing.T) {
	reg := prometheus.NewRegistry()
	m := worker.NewMetrics(reg)

	m.BundleIngested.WithLabelValues("reg-src").Add(0)
	m.SignatureIngested.WithLabelValues("reg-src", "SECP256K1", "ECDSA").Add(0)
	m.KEqualsDRecovered.Add(0)
	m.KeysStatusTransition.WithLabelValues("active", "broken_dupnonce").Add(0)
	m.PGTxDuration.Observe(0)
	m.ReuseComponentSkipped.WithLabelValues("SECP256K1").Add(0)
	m.IngestPath.WithLabelValues("slow").Add(0)

	mfs, err := reg.Gather()
	if err != nil {
		t.Fatalf("gather: %v", err)
	}

	names := make([]string, 0, len(mfs))
	for _, mf := range mfs {
		names = append(names, mf.GetName())
	}
	sort.Strings(names)
	want := []string{
		"bn_bundle_ingested_total",
		"bn_ingest_path_total",
		"bn_k_equals_d_recovered_total",
		"bn_k_equals_qx_recovered_total",
		"bn_k_equals_qy_recovered_total",
		"bn_keys_status_transition_total",
		"bn_nonce_is_hash_recovered_total",
		"bn_pg_tx_duration_seconds",
		"bn_reuse_component_skipped_total",
		"bn_reuse_deadlock_total",
		"bn_signature_ingested_total",
		"bn_small_nonce_recovered_total",
		"bn_small_privatekey_recovered_total",
	}
	if !reflect.DeepEqual(names, want) {
		t.Errorf("ingest-worker metric inventory drifted:\n got  = %v\n want = %v", names, want)
	}

	forbidden := map[string]bool{
		"pubkey":           true,
		"attack_params_id": true,
		"signature_count":  true,
	}
	for _, mf := range mfs {
		for _, mt := range mf.GetMetric() {
			for _, lp := range mt.GetLabel() {
				if forbidden[lp.GetName()] {
					t.Errorf("metric %q has forbidden high-cardinality label %q",
						mf.GetName(), lp.GetName())
				}
			}
		}
	}
}
