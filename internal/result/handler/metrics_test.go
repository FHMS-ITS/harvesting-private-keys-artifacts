package handler_test

import (
	"context"
	"reflect"
	"sort"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	dto "github.com/prometheus/client_model/go"

	"bn/internal/pgstore"
	"bn/internal/result/handler"
	v1 "bn/schemas/gen/go/biased_nonces/v1"
)

func TestRunBumpsAttemptWriteErrorOnBatchFailure(t *testing.T) {
	reg := prometheus.NewRegistry()
	m := handler.NewMetrics(reg)
	store := &fakeStore{err: context.Canceled}
	h := handler.New(store, &fakeCH{}, unitLogger(), m, 1, time.Hour)

	d := goodDelivery(t, v1.Outcome_OUTCOME_FAILURE)
	ch := make(chan handler.Delivery, 1)
	ch <- d
	cancel, wait := runLoop(t, h, ch)
	defer wait()
	defer cancel()

	waitUntil(t, "delivery requeued", func() bool { _, rq, _ := d.disposition(); return rq == 1 })
	if a, _, drop := d.disposition(); a != 0 || drop != 0 {
		t.Errorf("disposition ack:%d drop:%d, want both 0 (requeue only)", a, drop)
	}
	if v := handlerCounterValue(t, reg, "bn_attempts_write_error_total",
		map[string]string{"reason": "context_canceled"}); v != 1 {
		t.Errorf("bn_attempts_write_error_total{reason=context_canceled} = %v, want 1", v)
	}
}

func TestRunBumpsAttemptWrittenAndTransition(t *testing.T) {
	reg := prometheus.NewRegistry()
	m := handler.NewMetrics(reg)
	store := &fakeStore{summary: pgstore.BatchSummary{Transitions: 1}}
	h := handler.New(store, &fakeCH{}, unitLogger(), m, 1, time.Hour)

	d := goodDelivery(t, v1.Outcome_OUTCOME_SUCCESS)
	ch := make(chan handler.Delivery, 1)
	ch <- d
	cancel, wait := runLoop(t, h, ch)
	defer wait()
	defer cancel()

	waitUntil(t, "delivery acked", func() bool { a, _, _ := d.disposition(); return a == 1 })
	if v := handlerCounterValue(t, reg, "bn_attempt_written_total",
		map[string]string{"outcome": "OUTCOME_SUCCESS"}); v != 1 {
		t.Errorf("AttemptWritten{SUCCESS} = %v, want 1", v)
	}
	if v := handlerCounterValue(t, reg, "bn_keys_status_transition_total",
		map[string]string{"from": "active", "to": "broken_hnp"}); v != 1 {
		t.Errorf("KeysStatusTransition = %v, want 1", v)
	}
}

func TestRunLoudlyReportsDroppedRecovery(t *testing.T) {
	reg := prometheus.NewRegistry()
	m := handler.NewMetrics(reg)
	store := &fakeStore{}
	h := handler.New(store, &fakeCH{}, unitLogger(), m, 1, time.Hour)

	badSuccess := goodResult(v1.Outcome_OUTCOME_SUCCESS)
	badSuccess.WinningReduction = ""
	d := &fakeDelivery{body: string(marshalBatch(
		goodResult(v1.Outcome_OUTCOME_FAILURE),
		badSuccess,
	))}
	in := make(chan handler.Delivery, 1)
	in <- d
	cancel, wait := runLoop(t, h, in)
	defer wait()
	defer cancel()

	waitUntil(t, "sibling settled", func() bool { return len(store.calls()) == 1 })
	if got := len(store.calls()[0]); got != 1 {
		t.Fatalf("settled %d results, want 1 (the valid FAILURE; the bad SUCCESS is dropped)", got)
	}
	waitUntil(t, "delivery acked", func() bool { a, _, _ := d.disposition(); return a == 1 })

	if v := handlerCounterValue(t, reg, "bn_recovery_dropped_total",
		map[string]string{"reason": "missing_winning_reduction"}); v != 1 {
		t.Errorf("bn_recovery_dropped_total{missing_winning_reduction} = %v, want 1", v)
	}
}

func TestRunLoudlyReportsDroppedRecoveryOnAllInvalidBatch(t *testing.T) {
	reg := prometheus.NewRegistry()
	m := handler.NewMetrics(reg)
	store := &fakeStore{}
	h := handler.New(store, &fakeCH{}, unitLogger(), m, 1, time.Hour)

	badSuccess := goodResult(v1.Outcome_OUTCOME_SUCCESS)
	badSuccess.WinningReduction = ""
	bad := &fakeDelivery{body: string(marshalBatch(badSuccess))}
	good := goodDelivery(t, v1.Outcome_OUTCOME_FAILURE)

	in := make(chan handler.Delivery, 2)
	in <- bad
	in <- good
	cancel, wait := runLoop(t, h, in)
	defer wait()
	defer cancel()

	waitUntil(t, "all-invalid delivery dropped", func() bool { _, _, drop := bad.disposition(); return drop == 1 })
	if a, rq, _ := bad.disposition(); a != 0 || rq != 0 {
		t.Errorf("all-invalid disposition ack:%d rq:%d, want both 0 (nack-without-requeue)", a, rq)
	}

	waitUntil(t, "loop drained past the drop", func() bool { return len(store.calls()) == 1 })
	if got := len(store.calls()[0]); got != 1 {
		t.Fatalf("settled %d results, want 1 (the trailing FAILURE)", got)
	}
	waitUntil(t, "trailing delivery acked", func() bool { a, _, _ := good.disposition(); return a == 1 })

	if v := handlerCounterValue(t, reg, "bn_recovery_dropped_total",
		map[string]string{"reason": "missing_winning_reduction"}); v != 1 {
		t.Errorf("bn_recovery_dropped_total{missing_winning_reduction} = %v, want 1", v)
	}
	if handlerCounterFamilyPresent(t, reg, "bn_result_poison_total") {
		t.Errorf("bn_result_poison_total incremented on an all-invalid batch (already per-result-metered)")
	}
}

func TestMetricInventoryAndCardinality(t *testing.T) {
	reg := prometheus.NewRegistry()
	m := handler.NewMetrics(reg)

	m.AttemptWritten.WithLabelValues("OUTCOME_SUCCESS").Add(0)
	m.KeysStatusTransition.WithLabelValues("active", "broken_hnp").Add(0)
	m.ResultPoison.WithLabelValues("unmarshal").Add(0)
	m.RecoveryDropped.WithLabelValues("missing_winning_reduction").Add(0)
	m.AttemptWriteError.WithLabelValues("insert").Add(0)
	m.CHWriteError.WithLabelValues("transient").Add(0)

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
		"bn_attempt_written_total",
		"bn_attempts_write_error_total",
		"bn_ch_write_error_total",
		"bn_keys_status_transition_total",
		"bn_recovery_dropped_total",
		"bn_result_poison_total",
	}
	if !reflect.DeepEqual(names, want) {
		t.Errorf("result-handler metric inventory drifted:\n got  = %v\n want = %v", names, want)
	}

	forbidden := map[string]bool{
		"pubkey":          true,
		"bias_size":       true,
		"signature_count": true,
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

func handlerCounterValue(t *testing.T, reg *prometheus.Registry, name string, labels map[string]string) float64 {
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
			if handlerLabelsMatch(mt.GetLabel(), labels) {
				return mt.GetCounter().GetValue()
			}
		}
	}
	t.Fatalf("metric %q with labels %v not found", name, labels)
	return 0
}

func handlerCounterFamilyPresent(t *testing.T, reg *prometheus.Registry, name string) bool {
	t.Helper()
	mfs, err := reg.Gather()
	if err != nil {
		t.Fatalf("gather: %v", err)
	}
	for _, mf := range mfs {
		if mf.GetName() == name {
			return true
		}
	}
	return false
}

func handlerLabelsMatch(got []*dto.LabelPair, want map[string]string) bool {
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
