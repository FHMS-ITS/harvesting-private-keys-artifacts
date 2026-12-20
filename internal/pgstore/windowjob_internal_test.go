package pgstore

import (
	"testing"

	"bn/internal/window"
	v1 "bn/schemas/gen/go/biased_nonces/v1"
)

func poolOf(seqs ...int64) []SeqSigRow {
	pool := make([]SeqSigRow, len(seqs))
	for i, s := range seqs {
		pool[i] = SeqSigRow{R: []byte{byte(s)}, S: []byte{byte(s)}, MsgHash: []byte{byte(s)}, IngestSeq: s}
	}
	return pool
}

func TestEmbedSharedPoolJobMultiCell(t *testing.T) {
	pool := poolOf(10, 20, 30, 40, 50, 60)
	pa := &v1.AttackParam{BiasPosition: 1}
	pb := &v1.AttackParam{BiasPosition: 2}
	cells := []embedCell{
		{Param: pa, EndSeqs: []int64{30, 60}, IngestOffsets: []uint32{0, 3}, N: 3, Mode: window.Tile},
		{Param: pb, EndSeqs: []int64{50}, IngestOffsets: []uint32{0}, N: 5, Mode: window.None},
	}
	job := &v1.AttackJob{}
	stale, mode, err := EmbedSharedPoolJob(job, pool, cells, 1, "s")
	if err != nil {
		t.Fatalf("EmbedSharedPoolJob: %v", err)
	}
	if stale != 0 {
		t.Fatalf("stale = %d, want 0 (every window backed)", stale)
	}
	if mode != "mixed" {
		t.Fatalf("mode = %q, want mixed (tile + none disagree)", mode)
	}
	if len(job.Signatures) != 6 {
		t.Fatalf("embedded %d signatures, want 6 (the FULL union pool, once)", len(job.Signatures))
	}
	if len(job.Params) != 2 || job.Params[0] != pa || job.Params[1] != pb {
		t.Fatalf("params = %v, want [pa pb] in input order", job.Params)
	}
	if !equalU32(job.Params[0].WindowOffsets, []uint32{0, 3}) {
		t.Fatalf("cell A array offsets = %v, want [0 3]", job.Params[0].WindowOffsets)
	}
	if !equalU32(job.Params[0].WindowIngestOffsets, []uint32{0, 3}) {
		t.Fatalf("cell A ingest offsets = %v, want [0 3] (global, carried)", job.Params[0].WindowIngestOffsets)
	}
	if !equalU32(job.Params[1].WindowOffsets, []uint32{0}) {
		t.Fatalf("cell B array offsets = %v, want [0]", job.Params[1].WindowOffsets)
	}
}

func TestEmbedSharedPoolJobOmitsFullyStaleCell(t *testing.T) {
	pool := poolOf(10, 20, 30, 40)
	pa := &v1.AttackParam{BiasPosition: 1}
	pb := &v1.AttackParam{BiasPosition: 2}
	cells := []embedCell{
		{Param: pa, EndSeqs: []int64{40, 999}, IngestOffsets: []uint32{2, 99}, N: 2, Mode: window.Slide},
		{Param: pb, EndSeqs: []int64{999}, IngestOffsets: []uint32{99}, N: 2, Mode: window.Slide},
	}
	job := &v1.AttackJob{}
	stale, mode, err := EmbedSharedPoolJob(job, pool, cells, 1, "s")
	if err != nil {
		t.Fatalf("EmbedSharedPoolJob: %v", err)
	}
	if stale != 2 {
		t.Fatalf("stale = %d, want 2 (A's absent window + B's only window)", stale)
	}
	if len(job.Params) != 1 || job.Params[0] != pa {
		t.Fatalf("params = %v, want only cell A (B fully stale → omitted)", job.Params)
	}
	if !equalU32(job.Params[0].WindowOffsets, []uint32{2}) {
		t.Fatalf("cell A offsets = %v, want [2] (only the surviving window)", job.Params[0].WindowOffsets)
	}
	if mode != string(window.Slide) {
		t.Fatalf("mode = %q, want slide (only the surviving cell colours the label)", mode)
	}
	if len(job.Signatures) != 4 {
		t.Fatalf("embedded %d signatures, want 4 (full pool, never trimmed to survivors)", len(job.Signatures))
	}
}

func TestEmbedSharedPoolJobAllStaleEmbedsNothing(t *testing.T) {
	pool := poolOf(10, 20)
	pa := &v1.AttackParam{BiasPosition: 1}
	cells := []embedCell{{Param: pa, EndSeqs: []int64{999}, IngestOffsets: []uint32{9}, N: 2, Mode: window.Tile}}
	job := &v1.AttackJob{}
	stale, mode, err := EmbedSharedPoolJob(job, pool, cells, 1, "s")
	if err != nil {
		t.Fatalf("EmbedSharedPoolJob: %v", err)
	}
	if stale != 1 || mode != "" || len(job.Params) != 0 {
		t.Fatalf("all-stale = (stale %d, mode %q, %d params), want (1, \"\", 0)", stale, mode, len(job.Params))
	}
	if job.Signatures != nil {
		t.Fatalf("all-stale job embedded %d signatures, want none", len(job.Signatures))
	}
}

func TestEmbedSharedPoolJobFailsLoudOnOffsetMismatch(t *testing.T) {
	pool := poolOf(10, 20, 30)
	cells := []embedCell{{Param: &v1.AttackParam{}, EndSeqs: []int64{30}, IngestOffsets: nil, N: 2, Mode: window.Slide}}
	if _, _, err := EmbedSharedPoolJob(&v1.AttackJob{}, pool, cells, 1, "s"); err == nil {
		t.Fatal("expected fail-loud when a cell's ingest offsets are not 1:1 with its end seqs")
	}
}

func flattenEnds(chunks []windowChunk) []int64 {
	var out []int64
	for _, c := range chunks {
		out = append(out, c.EndSeqs...)
	}
	return out
}

func eqInt64Slice(a, b []int64) bool {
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

func TestWindowChunksFromSeqsPositionalMapping(t *testing.T) {
	cases := []struct {
		name  string
		seqs  []int64
		count int64
		n     int
		mode  window.Mode
		want  []int64
	}{
		{"slide gaps", []int64{10, 25, 100, 7000}, 4, 2, window.Slide, []int64{25, 100, 7000}},
		{"slide ties", []int64{10, 10, 25, 25}, 4, 2, window.Slide, []int64{10, 25, 25}},
		{"none oldest", []int64{10, 25, 100, 7000}, 4, 2, window.None, []int64{25}},
		{"tile disjoint", []int64{10, 20, 30, 40, 50, 60, 70, 80}, 8, 2, window.Tile, []int64{20, 40, 60, 80}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			chunks, err := windowChunksFromSeqs(c.seqs, c.count, c.n, WindowPlan{Mode: c.mode}, 0, 1, "src")
			if err != nil {
				t.Fatalf("windowChunksFromSeqs: %v", err)
			}
			if got := flattenEnds(chunks); !eqInt64Slice(got, c.want) {
				t.Fatalf("end seqs = %v, want %v", got, c.want)
			}
		})
	}
}

func TestWindowChunksFromSeqsWatermarkBound(t *testing.T) {
	seqs := []int64{10, 20, 30, 40, 50}
	cases := []struct {
		name      string
		n         int
		mode      window.Mode
		watermark int64
		want      []int64
	}{
		{"slide wm0 whole history", 2, window.Slide, 0, []int64{20, 30, 40, 50}},
		{"slide wm3 only new trailing windows", 2, window.Slide, 3, []int64{40, 50}},
		{"slide wm4 single newest window", 2, window.Slide, 4, []int64{50}},
		{"slide wm==count nothing new", 2, window.Slide, 5, nil},
		{"slide wm>count nothing new", 2, window.Slide, 9, nil},
		{"none wm1 oldest window still new", 2, window.None, 1, []int64{20}},
		{"none wm2 oldest window already scheduled", 2, window.None, 2, nil},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			chunks, err := windowChunksFromSeqs(seqs, 5, c.n, WindowPlan{Mode: c.mode}, c.watermark, 1, "src")
			if err != nil {
				t.Fatalf("windowChunksFromSeqs: %v", err)
			}
			if got := flattenEnds(chunks); !eqInt64Slice(got, c.want) {
				t.Fatalf("watermark=%d end seqs = %v, want %v", c.watermark, got, c.want)
			}
		})
	}
}

func TestWindowChunksFromSeqsWatermarkEquivalentToFilteredFull(t *testing.T) {
	const count = 200
	const n = 3
	seqs := make([]int64, count)
	for i := range seqs {
		seqs[i] = int64(i)*11 + 5
	}
	full, err := windowChunksFromSeqs(seqs, count, n, WindowPlan{Mode: window.Slide}, 0, 1, "src")
	if err != nil {
		t.Fatalf("full: %v", err)
	}
	fullEnds := flattenEnds(full)
	for _, wm := range []int64{0, 1, 50, 137, count - 1, count} {
		bounded, err := windowChunksFromSeqs(seqs, count, n, WindowPlan{Mode: window.Slide}, wm, 1, "src")
		if err != nil {
			t.Fatalf("watermark %d: %v", wm, err)
		}
		var want []int64
		for _, e := range fullEnds {
			j := seqIndex(seqRows(seqs), e) + 1
			if int64(j) > wm {
				want = append(want, e)
			}
		}
		if got := flattenEnds(bounded); !eqInt64Slice(got, want) {
			t.Fatalf("watermark=%d ends = %v, want (full filtered j>wm) %v", wm, got, want)
		}
	}
}

func seqRows(seqs []int64) []SeqSigRow {
	rows := make([]SeqSigRow, len(seqs))
	for i, s := range seqs {
		rows[i] = SeqSigRow{IngestSeq: s}
	}
	return rows
}

func seqIndex(keySigs []SeqSigRow, seq int64) int {
	lo, hi := 0, len(keySigs)-1
	for lo <= hi {
		mid := int(uint(lo+hi) >> 1)
		switch {
		case keySigs[mid].IngestSeq == seq:
			return mid
		case keySigs[mid].IngestSeq < seq:
			lo = mid + 1
		default:
			hi = mid - 1
		}
	}
	return -1
}

func TestWindowChunksFromSeqsFailsLoudOnMissingOrdinal(t *testing.T) {
	if _, err := windowChunksFromSeqs([]int64{10, 20, 30}, 5, 2, WindowPlan{Mode: window.Slide}, 0, 42, "src"); err == nil {
		t.Fatal("want a loud error when an enumerated ordinal exceeds the fetched seqs; got nil")
	}
}

func TestWindowChunksFromSeqsLargeSlideCoversAll(t *testing.T) {
	const count = 5000
	const n = 2
	seqs := make([]int64, count)
	for i := range seqs {
		seqs[i] = int64(i)*7 + 3
	}
	chunks, err := windowChunksFromSeqs(seqs, count, n, WindowPlan{Mode: window.Slide}, 0, 1, "src")
	if err != nil {
		t.Fatalf("windowChunksFromSeqs: %v", err)
	}
	ends := flattenEnds(chunks)
	if len(ends) != count-n+1 {
		t.Fatalf("slide covered %d windows, want %d (count-n+1)", len(ends), count-n+1)
	}
	if ends[0] != seqs[n-1] {
		t.Fatalf("first end = %d, want seqs[%d]=%d (oldest window ends at ordinal n)", ends[0], n-1, seqs[n-1])
	}
	if ends[len(ends)-1] != seqs[count-1] {
		t.Fatalf("last end = %d, want seqs[%d]=%d (last window ends at ordinal count)", ends[len(ends)-1], count-1, seqs[count-1])
	}
}
