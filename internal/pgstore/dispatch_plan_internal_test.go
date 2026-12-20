package pgstore

import (
	"reflect"
	"testing"

	"bn/internal/outbox"
	"bn/internal/window"
	v1 "bn/schemas/gen/go/biased_nonces/v1"
)

func allEndSeqs(jobs []DispatchJob) []int64 {
	var out []int64
	for _, j := range jobs {
		for _, c := range j.Cells {
			out = append(out, c.EndSeqs...)
		}
	}
	return out
}

func equalI64(a, b []int64) bool {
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

func TestPlaceBatchAdmitsWindowsInBand(t *testing.T) {
	axis := DispatchAxis{
		KeyID: 1, Pubkey: []byte("pk"), Curve: v1.Curve_CURVE_SECP256K1, Algo: v1.Algo_ALGO_ECDSA,
		Source: "s1", Count: 10,
	}
	param := outbox.Param{BiasType: biasTypeZero, BiasPosition: biasPositionPrefix, SignatureCount: 3}
	cross := Cross{SignatureCount: 3, BiasClasses: []string{"zero-prefix"}, Params: []outbox.Param{param}}
	band := []int64{100, 200, 300, 400, 500}

	slide := &DispatchAxisPlan{crosses: []Cross{cross}, planFor: func(_, _ string) (WindowPlan, bool) {
		return WindowPlan{Mode: window.Slide}, true
	}}
	jobs, crossings, _, err := slide.PlaceBatch(axis, band, 0)
	if err != nil {
		t.Fatalf("slide PlaceBatch: %v", err)
	}
	if got := allEndSeqs(jobs); !equalI64(got, []int64{300, 400, 500}) {
		t.Fatalf("slide end seqs = %v, want [300 400 500]", got)
	}
	if crossings["zero-prefix"] != 1 {
		t.Fatalf("slide crossings = %v, want zero-prefix:1 (breakover 3 in (0,5])", crossings)
	}

	step := &DispatchAxisPlan{crosses: []Cross{cross}, planFor: func(_, _ string) (WindowPlan, bool) {
		return WindowPlan{Mode: window.Step, Stride: 2}, true
	}}
	jobs, _, _, err = step.PlaceBatch(axis, band, 0)
	if err != nil {
		t.Fatalf("step PlaceBatch: %v", err)
	}
	if got := allEndSeqs(jobs); !equalI64(got, []int64{300, 500}) {
		t.Fatalf("step end seqs = %v, want [300 500]", got)
	}

	jobs, crossings, _, err = slide.PlaceBatch(axis, band, 2)
	if err != nil {
		t.Fatalf("shifted slide PlaceBatch: %v", err)
	}
	if got := allEndSeqs(jobs); !equalI64(got, []int64{100, 200, 300, 400, 500}) {
		t.Fatalf("shifted slide end seqs = %v, want all five", got)
	}
	if crossings["zero-prefix"] != 1 {
		t.Fatalf("shifted crossings = %v, want zero-prefix:1", crossings)
	}

	if jobs, _, _, _ := slide.PlaceBatch(axis, nil, 0); len(jobs) != 0 {
		t.Fatalf("empty band produced %d jobs, want 0", len(jobs))
	}
	empty := &DispatchAxisPlan{}
	if jobs, _, _, _ := empty.PlaceBatch(axis, band, 0); len(jobs) != 0 {
		t.Fatalf("no-cells plan produced %d jobs, want 0", len(jobs))
	}
	if empty.HasWork() {
		t.Fatal("empty plan HasWork() = true, want false")
	}
}

func TestScheduleAndPlaceBatchAgreeOnSharedPoolJobs(t *testing.T) {
	seqs := []int64{11, 22, 33, 44, 55, 66, 77, 88}
	count := int64(len(seqs))
	pubkey := []byte("pk-equiv")
	keyID := int64(7)
	curve, algo, source := v1.Curve_CURVE_SECP256K1, v1.Algo_ALGO_ECDSA, "s1"
	pNone := outbox.Param{BiasType: biasTypeZero, BiasPosition: biasPositionPrefix, SignatureCount: 3}
	pSlide := outbox.Param{BiasType: biasTypeZero, BiasPosition: biasPositionSuffix, SignatureCount: 3}

	wNone, err := admitWindowsFromSeqs(seqs, count, 3, WindowPlan{Mode: window.None}, 0, keyID, source)
	if err != nil {
		t.Fatalf("admitWindowsFromSeqs none: %v", err)
	}
	wSlide, err := admitWindowsFromSeqs(seqs, count, 3, WindowPlan{Mode: window.Slide}, 0, keyID, source)
	if err != nil {
		t.Fatalf("admitWindowsFromSeqs slide: %v", err)
	}
	collected := []collectedCell{
		{param: pNone, n: 3, mode: window.None},
		{param: pSlide, n: 3, mode: window.Slide},
	}
	cellWindows := []jointCellWindows{{N: 3, Windows: wNone}, {N: 3, Windows: wSlide}}
	chunks, ovSchedule := jointChunkWindows(cellWindows)
	jobsSchedule := buildSharedPoolJobs(pubkey, keyID, curve, algo, source, collected, chunks)

	axis := DispatchAxis{KeyID: keyID, Pubkey: pubkey, Curve: curve, Algo: algo, Source: source, Count: count}
	plan := &DispatchAxisPlan{
		crosses: []Cross{{SignatureCount: 3, BiasClasses: []string{"zero-prefix", "zero-suffix"}, Params: []outbox.Param{pNone, pSlide}}},
		planFor: func(_, position string) (WindowPlan, bool) {
			if position == targetPositionPrefix {
				return WindowPlan{Mode: window.None}, true
			}
			return WindowPlan{Mode: window.Slide}, true
		},
	}
	jobsPlace, _, ovPlace, err := plan.PlaceBatch(axis, seqs, 0)
	if err != nil {
		t.Fatalf("PlaceBatch: %v", err)
	}

	if ovSchedule != ovPlace {
		t.Fatalf("boundary overlap differs: schedule=%d place=%d", ovSchedule, ovPlace)
	}
	if !reflect.DeepEqual(jobsSchedule, jobsPlace) {
		t.Fatalf("shared-pool jobs differ between the schedule and live paths:\n schedule=%+v\n place=%+v", jobsSchedule, jobsPlace)
	}
	if len(jobsSchedule) != 1 || len(jobsSchedule[0].Cells) != 2 {
		t.Fatalf("want 1 job with 2 cells (C→1), got %d job(s) with cells %v", len(jobsSchedule), jobsSchedule)
	}
}
