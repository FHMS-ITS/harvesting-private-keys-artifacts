package pgstore

import "testing"

func TestWindowArrayOffsets_MapsEndSeqsToStarts(t *testing.T) {
	pool := []SeqSigRow{
		{IngestSeq: 10}, {IngestSeq: 20}, {IngestSeq: 30}, {IngestSeq: 40}, {IngestSeq: 50},
	}
	got, err := windowArrayOffsets(pool, []int64{30, 50}, 3)
	if err != nil {
		t.Fatalf("windowArrayOffsets: %v", err)
	}
	want := []uint32{0, 2}
	if len(got) != len(want) || got[0] != want[0] || got[1] != want[1] {
		t.Fatalf("windowArrayOffsets = %v; want %v", got, want)
	}
}

func TestWindowArrayOffsets_EndSeqNotInPool(t *testing.T) {
	pool := []SeqSigRow{{IngestSeq: 10}, {IngestSeq: 20}, {IngestSeq: 30}}
	if _, err := windowArrayOffsets(pool, []int64{99}, 2); err == nil {
		t.Fatalf("windowArrayOffsets(absent end seq) = nil error; want failure")
	}
}

func TestWindowArrayOffsets_WindowDoesNotFit(t *testing.T) {
	pool := []SeqSigRow{{IngestSeq: 10}, {IngestSeq: 20}, {IngestSeq: 30}}
	if _, err := windowArrayOffsets(pool, []int64{20}, 3); err == nil {
		t.Fatalf("windowArrayOffsets(under-fit window) = nil error; want failure")
	}
}
