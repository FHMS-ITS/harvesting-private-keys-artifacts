package pgstore

import (
	"math/rand"
	"testing"
)

func withLiveSlideCaps(t *testing.T, targetMs, maxEmbeddedSigs int) {
	t.Helper()
	pt, pm := liveSlideJobTargetMs, liveSlideMaxEmbeddedSigs
	liveSlideJobTargetMs, liveSlideMaxEmbeddedSigs = targetMs, maxEmbeddedSigs
	t.Cleanup(func() { liveSlideJobTargetMs, liveSlideMaxEmbeddedSigs = pt, pm })
}

func consecutiveWindows(firstOrd, count int) []admittedWindow {
	ws := make([]admittedWindow, count)
	for i := range ws {
		ord := firstOrd + i
		ws[i] = admittedWindow{ord: ord, seq: int64(ord) * 10}
	}
	return ws
}

func flattenChunks(chunks []windowChunk) []int64 {
	var out []int64
	for _, c := range chunks {
		out = append(out, c.EndSeqs...)
	}
	return out
}

func flattenWindows(ws []admittedWindow) []int64 {
	out := make([]int64, len(ws))
	for i, w := range ws {
		out[i] = w.seq
	}
	return out
}

func equalInt64(a, b []int64) bool {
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

func chunkSpan(ords []int, n int) int {
	if len(ords) == 0 {
		return 0
	}
	return ords[len(ords)-1] - ords[0] + n
}

func TestLiveSlideCapsDefaults(t *testing.T) {
	if liveSlideJobTargetMs != 600_000 {
		t.Errorf("liveSlideJobTargetMs default = %d, want 600_000", liveSlideJobTargetMs)
	}
	if liveSlideMaxEmbeddedSigs != 600_000 {
		t.Errorf("liveSlideMaxEmbeddedSigs default = %d, want 600_000", liveSlideMaxEmbeddedSigs)
	}
}

func TestKWallWindowsDerivation(t *testing.T) {
	withLiveSlideCaps(t, 60_000, 300_000)
	cases := []struct {
		n    int
		want int
	}{
		{2, 30_000_000 / (3 * 3 * 3)},
		{5, 30_000_000 / (6 * 6 * 6)},
		{30, 30_000_000 / (31 * 31 * 31)},
		{1023, 1},
	}
	for _, c := range cases {
		if got := kWallWindows(c.n); got != c.want {
			t.Errorf("kWallWindows(%d) = %d, want %d", c.n, got, c.want)
		}
	}
}

func TestKWallWindowsMonotoneNonIncreasing(t *testing.T) {
	withLiveSlideCaps(t, 60_000, 300_000)
	prev := kWallWindows(2)
	for n := 3; n <= 400; n++ {
		got := kWallWindows(n)
		if got > prev {
			t.Fatalf("kWallWindows not monotone non-increasing: k(%d)=%d > k(%d)=%d", n, got, n-1, prev)
		}
		if got < 1 {
			t.Fatalf("kWallWindows(%d)=%d < 1 (must clamp to the floor)", n, got)
		}
		prev = got
	}
}

func TestChunkLiveSlideWindowsEmpty(t *testing.T) {
	withLiveSlideCaps(t, 60_000, 300_000)
	if got := chunkLiveSlideWindows(nil, 4); got != nil {
		t.Fatalf("empty input → %v, want nil", got)
	}
	if got := chunkLiveSlideWindows([]admittedWindow{}, 4); got != nil {
		t.Fatalf("empty slice → %v, want nil", got)
	}
}

func TestChunkLiveSlideWindowsSubCapSingleChunk(t *testing.T) {
	withLiveSlideCaps(t, 60_000, 300_000)
	ws := consecutiveWindows(4, 12)
	chunks := chunkLiveSlideWindows(ws, 4)
	if len(chunks) != 1 {
		t.Fatalf("sub-cap delta → %d chunks, want 1", len(chunks))
	}
	if !equalInt64(chunks[0].EndSeqs, flattenWindows(ws)) {
		t.Fatalf("single chunk = %v, want the whole input", chunks[0].EndSeqs)
	}
}

func TestChunkLiveSlideWindowsCarriesGlobalOffsets(t *testing.T) {
	const n = 3
	withLiveSlideCaps(t, 60_000, 300_000)
	chunks := chunkLiveSlideWindows(consecutiveWindows(7, 5), n)
	if len(chunks) != 1 {
		t.Fatalf("sub-cap → %d chunks, want 1", len(chunks))
	}
	if got, want := chunks[0].IngestOffsets, []uint32{4, 5, 6, 7, 8}; !equalU32(got, want) {
		t.Fatalf("single-chunk ingest offsets = %v, want %v (global ord−n)", got, want)
	}

	withLiveSlideCaps(t, 1_000_000_000, 5)
	chunks2 := chunkLiveSlideWindows(consecutiveWindows(7, 8), n)
	if len(chunks2) < 2 {
		t.Fatalf("span cap should force >1 chunk, got %d", len(chunks2))
	}
	var flat []uint32
	for _, c := range chunks2 {
		flat = append(flat, c.IngestOffsets...)
	}
	if want := []uint32{4, 5, 6, 7, 8, 9, 10, 11}; !equalU32(flat, want) {
		t.Fatalf("multi-chunk ingest offsets = %v, want %v (must NOT restart per chunk)", flat, want)
	}
}

func equalU32(a, b []uint32) bool {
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

func TestChunkLiveSlideWindowsCountBound(t *testing.T) {
	withLiveSlideCaps(t, 60_000, 1_000_000_000)
	n := 30
	k := kWallWindows(n)
	ws := consecutiveWindows(100, k*2+5)
	chunks := chunkLiveSlideWindows(ws, n)
	for i, c := range chunks {
		if len(c.EndSeqs) > k {
			t.Fatalf("chunk %d has %d windows, exceeds kWall=%d", i, len(c.EndSeqs), k)
		}
	}
	if !equalInt64(flattenChunks(chunks), flattenWindows(ws)) {
		t.Fatalf("count-bound chunks do not reassemble the input")
	}
	for i := 0; i < len(chunks)-1; i++ {
		if len(chunks[i].EndSeqs) != k {
			t.Fatalf("non-final chunk %d has %d windows, want the full kWall=%d", i, len(chunks[i].EndSeqs), k)
		}
	}
}

func TestChunkLiveSlideWindowsSpanBound(t *testing.T) {
	const n = 4
	withLiveSlideCaps(t, 1_000_000_000, 8)
	ws := consecutiveWindows(4, 20)
	chunks := chunkLiveSlideWindows(ws, n)
	if len(chunks) < 2 {
		t.Fatalf("span cap should force multiple chunks, got %d", len(chunks))
	}
	for i, c := range chunks {
		ords := ordsOf(c.EndSeqs)
		if s := chunkSpan(ords, n); s > liveSlideMaxEmbeddedSigs {
			t.Fatalf("chunk %d span = %d, exceeds cap %d", i, s, liveSlideMaxEmbeddedSigs)
		}
	}
	if !equalInt64(flattenChunks(chunks), flattenWindows(ws)) {
		t.Fatalf("span-bound chunks do not reassemble the input")
	}
}

func TestChunkLiveSlideWindowsStridedSpanCountsGaps(t *testing.T) {
	const n = 4
	withLiveSlideCaps(t, 1_000_000_000, 10)
	ws := []admittedWindow{
		{ord: 4, seq: 40}, {ord: 7, seq: 70}, {ord: 10, seq: 100},
		{ord: 13, seq: 130}, {ord: 16, seq: 160},
	}
	chunks := chunkLiveSlideWindows(ws, n)
	for i, c := range chunks {
		if s := chunkSpan(ordsOf(c.EndSeqs), n); s > liveSlideMaxEmbeddedSigs {
			t.Fatalf("strided chunk %d span = %d, exceeds cap %d", i, s, liveSlideMaxEmbeddedSigs)
		}
	}
	want := [][]int64{{40, 70, 100}, {130, 160}}
	if len(chunks) != len(want) {
		t.Fatalf("strided chunks = %v, want %v", chunks, want)
	}
	for i := range want {
		if !equalInt64(chunks[i].EndSeqs, want[i]) {
			t.Fatalf("strided chunk %d = %v, want %v", i, chunks[i].EndSeqs, want[i])
		}
	}
}

func TestChunkLiveSlideWindowsLoneOverCapWindowStillEmits(t *testing.T) {
	const n = 10
	withLiveSlideCaps(t, 1_000_000_000, 3)
	ws := consecutiveWindows(4, 3)
	chunks := chunkLiveSlideWindows(ws, n)
	if len(chunks) != 3 {
		t.Fatalf("each lone over-cap window should be its own chunk: got %d chunks, want 3", len(chunks))
	}
	for i, c := range chunks {
		if len(c.EndSeqs) != 1 {
			t.Fatalf("chunk %d has %d windows, want 1 (floor)", i, len(c.EndSeqs))
		}
	}
	if !equalInt64(flattenChunks(chunks), flattenWindows(ws)) {
		t.Fatalf("lone-window chunks dropped a window")
	}
}

func TestChunkLiveSlideWindowsPartitionExactness(t *testing.T) {
	rng := rand.New(rand.NewSource(1))
	for iter := 0; iter < 2000; iter++ {
		n := 1 + rng.Intn(40)
		targetMs := 1 + rng.Intn(120_000)
		maxSigs := 1 + rng.Intn(500)
		withCapsRaw(targetMs, maxSigs, func() {
			count := rng.Intn(400)
			stride := 1 + rng.Intn(4)
			ws := make([]admittedWindow, count)
			ord := 1 + rng.Intn(100)
			for i := range ws {
				ws[i] = admittedWindow{ord: ord, seq: int64(ord)*10 + int64(i)}
				ord += stride
			}
			chunks := chunkLiveSlideWindows(ws, n)
			if !equalInt64(flattenChunks(chunks), flattenWindows(ws)) {
				t.Fatalf("iter %d: reassembly mismatch (n=%d target=%d max=%d count=%d stride=%d)",
					iter, n, targetMs, maxSigs, count, stride)
			}
			k := kWallWindows(n)
			for ci, c := range chunks {
				if len(c.EndSeqs) == 0 {
					t.Fatalf("iter %d: empty chunk %d", iter, ci)
				}
				if len(c.EndSeqs) > k {
					t.Fatalf("iter %d: chunk %d count %d > kWall %d", iter, ci, len(c.EndSeqs), k)
				}
				if len(c.EndSeqs) > 1 {
					if s := chunkSpan(ordsFromSeqSpread(ws, c.EndSeqs), n); s > maxSigs {
						t.Fatalf("iter %d: chunk %d span %d > cap %d", iter, ci, s, maxSigs)
					}
				}
			}
		})
	}
}

func ordsOf(seqs []int64) []int {
	out := make([]int, len(seqs))
	for i, s := range seqs {
		out[i] = int(s / 10)
	}
	return out
}

func ordsFromSeqSpread(ws []admittedWindow, chunk []int64) []int {
	byseq := make(map[int64]int, len(ws))
	for _, w := range ws {
		byseq[w.seq] = w.ord
	}
	out := make([]int, len(chunk))
	for i, s := range chunk {
		out[i] = byseq[s]
	}
	return out
}

func withCapsRaw(targetMs, maxEmbeddedSigs int, fn func()) {
	pt, pm := liveSlideJobTargetMs, liveSlideMaxEmbeddedSigs
	liveSlideJobTargetMs, liveSlideMaxEmbeddedSigs = targetMs, maxEmbeddedSigs
	defer func() { liveSlideJobTargetMs, liveSlideMaxEmbeddedSigs = pt, pm }()
	fn()
}

func jointCellOf(n int, ords ...int) jointCellWindows {
	ws := make([]admittedWindow, len(ords))
	for i, o := range ords {
		ws[i] = admittedWindow{ord: o, seq: int64(o) * 10}
	}
	return jointCellWindows{N: n, Windows: ws}
}

func perCellConcat(chunks []jointChunk, numCells int) [][]int64 {
	out := make([][]int64, numCells)
	for _, ch := range chunks {
		for _, cc := range ch.Cells {
			out[cc.Cell] = append(out[cc.Cell], cc.EndSeqs...)
		}
	}
	return out
}

func chunkEndOrds(ch jointChunk) []int {
	var ords []int
	for _, cc := range ch.Cells {
		for _, s := range cc.EndSeqs {
			ords = append(ords, int(s/10))
		}
	}
	return ords
}

func TestJointChunkWindowsEmpty(t *testing.T) {
	withLiveSlideCaps(t, 600_000, 600_000)
	if chunks, ov := jointChunkWindows(nil); chunks != nil || ov != 0 {
		t.Fatalf("nil input → (%v, %d), want (nil, 0)", chunks, ov)
	}
	if chunks, ov := jointChunkWindows([]jointCellWindows{{N: 4}, {N: 6}}); chunks != nil || ov != 0 {
		t.Fatalf("all-empty cells → (%v, %d), want (nil, 0)", chunks, ov)
	}
}

func TestJointChunkWindowsBundlesCellsUnderCaps(t *testing.T) {
	withLiveSlideCaps(t, 600_000, 600_000)
	cells := []jointCellWindows{
		jointCellOf(3, 3, 4, 5),
		jointCellOf(5, 5, 6, 7),
	}
	chunks, overlap := jointChunkWindows(cells)
	if len(chunks) != 1 {
		t.Fatalf("sub-cap bundle → %d chunks, want 1", len(chunks))
	}
	if overlap != 0 {
		t.Fatalf("single chunk → overlap %d, want 0", overlap)
	}
	ch := chunks[0]
	if ch.MaxN != 5 {
		t.Fatalf("chunk MaxN = %d, want 5 (max cell N)", ch.MaxN)
	}
	if want := []int64{30, 40, 50, 60, 70}; !equalInt64(ch.UnionEndSeqs, want) {
		t.Fatalf("UnionEndSeqs = %v, want %v (deduped union; the shared seq 50 once)", ch.UnionEndSeqs, want)
	}
	if len(ch.Cells) != 2 || ch.Cells[0].Cell != 0 || ch.Cells[1].Cell != 1 {
		t.Fatalf("chunk cells = %+v, want cells 0 then 1 in input order", ch.Cells)
	}
	if !equalInt64(ch.Cells[0].EndSeqs, []int64{30, 40, 50}) || !equalU32(ch.Cells[0].IngestOffsets, []uint32{0, 1, 2}) {
		t.Fatalf("cell 0 = seqs %v offs %v, want [30 40 50] / [0 1 2]", ch.Cells[0].EndSeqs, ch.Cells[0].IngestOffsets)
	}
	if !equalInt64(ch.Cells[1].EndSeqs, []int64{50, 60, 70}) || !equalU32(ch.Cells[1].IngestOffsets, []uint32{0, 1, 2}) {
		t.Fatalf("cell 1 = seqs %v offs %v, want [50 60 70] / [0 1 2]", ch.Cells[1].EndSeqs, ch.Cells[1].IngestOffsets)
	}
}

func TestJointChunkWindowsSummedComputeCap(t *testing.T) {
	withLiveSlideCaps(t, 6, 1_000_000_000)
	wallCapUs := int64(6) * 1000
	cells := []jointCellWindows{jointCellOf(10, 20, 21), jointCellOf(10, 20, 21)}
	chunks, _ := jointChunkWindows(cells)
	for i, ch := range chunks {
		var sum int64
		nWin := 0
		for _, cc := range ch.Cells {
			sum += costUs(cells[cc.Cell].N) * int64(len(cc.EndSeqs))
			nWin += len(cc.EndSeqs)
		}
		if nWin > 1 && sum > wallCapUs {
			t.Fatalf("chunk %d summed compute %d µs > cap %d", i, sum, wallCapUs)
		}
	}
	if got := perCellConcat(chunks, 2); !equalInt64(got[0], []int64{200, 210}) || !equalInt64(got[1], []int64{200, 210}) {
		t.Fatalf("per-cell concat = %v, want both cells [200 210]", got)
	}
}

func TestJointChunkWindowsUnionSpanCap(t *testing.T) {
	withLiveSlideCaps(t, 1_000_000_000, 6)
	cells := []jointCellWindows{jointCellOf(4, 4, 5, 6, 7, 8), jointCellOf(4, 4, 5, 6, 7, 8)}
	chunks, _ := jointChunkWindows(cells)
	if len(chunks) < 2 {
		t.Fatalf("span cap should force >1 chunk, got %d", len(chunks))
	}
	for i, ch := range chunks {
		ords := chunkEndOrds(ch)
		nWin := len(ords)
		lo, hi := ords[0], ords[0]
		for _, o := range ords {
			if o < lo {
				lo = o
			}
			if o > hi {
				hi = o
			}
		}
		if span := (hi - lo) + ch.MaxN; nWin > 1 && span > liveSlideMaxEmbeddedSigs {
			t.Fatalf("chunk %d union span %d > cap %d", i, span, liveSlideMaxEmbeddedSigs)
		}
	}
	got := perCellConcat(chunks, 2)
	for ci := 0; ci < 2; ci++ {
		if !equalInt64(got[ci], []int64{40, 50, 60, 70, 80}) {
			t.Fatalf("cell %d concat = %v, want [40 50 60 70 80]", ci, got[ci])
		}
	}
}

func TestJointChunkWindowsLoneOverCapShipsAlone(t *testing.T) {
	withLiveSlideCaps(t, 1_000_000_000, 3)
	chunks, _ := jointChunkWindows([]jointCellWindows{jointCellOf(10, 4, 5, 6)})
	if len(chunks) != 3 {
		t.Fatalf("each lone over-cap window its own chunk: got %d, want 3", len(chunks))
	}
	for i, ch := range chunks {
		if n := len(chunkEndOrds(ch)); n != 1 {
			t.Fatalf("chunk %d has %d windows, want 1", i, n)
		}
	}
}

func TestJointChunkWindowsBoundaryOverlap(t *testing.T) {
	withLiveSlideCaps(t, 1_000_000_000, 6)
	chunks, overlap := jointChunkWindows([]jointCellWindows{jointCellOf(4, 4, 5, 6, 7, 8, 9)})
	if len(chunks) != 2 {
		t.Fatalf("span cap should force exactly 2 chunks, got %d", len(chunks))
	}
	if overlap != 3 {
		t.Fatalf("boundary overlap = %d, want 3 (chunk pools [1..6] ∩ [4..9])", overlap)
	}
}

func TestJointChunkWindowsPartitionExactness(t *testing.T) {
	rng := rand.New(rand.NewSource(7))
	for iter := 0; iter < 3000; iter++ {
		numCells := 1 + rng.Intn(4)
		targetMs := 1 + rng.Intn(120_000)
		maxSigs := 2 + rng.Intn(500)
		withCapsRaw(targetMs, maxSigs, func() {
			cells := make([]jointCellWindows, numCells)
			inputs := make([][]int64, numCells)
			for ci := range cells {
				n := 1 + rng.Intn(30)
				count := rng.Intn(60)
				stride := 1 + rng.Intn(4)
				ord := 1 + rng.Intn(50)
				ws := make([]admittedWindow, count)
				for i := range ws {
					ws[i] = admittedWindow{ord: ord, seq: int64(ord) * 10}
					inputs[ci] = append(inputs[ci], ws[i].seq)
					ord += stride
				}
				cells[ci] = jointCellWindows{N: n, Windows: ws}
			}
			chunks, overlap := jointChunkWindows(cells)
			if overlap < 0 {
				t.Fatalf("iter %d: negative overlap %d", iter, overlap)
			}
			got := perCellConcat(chunks, numCells)
			for ci := range inputs {
				if !equalInt64(got[ci], inputs[ci]) {
					t.Fatalf("iter %d cell %d: per-cell concat mismatch\n got=%v\nwant=%v", iter, ci, got[ci], inputs[ci])
				}
			}
			wallCapUs := int64(targetMs) * 1000
			for chi, ch := range chunks {
				ords := chunkEndOrds(ch)
				if len(ords) == 0 {
					t.Fatalf("iter %d: empty chunk %d", iter, chi)
				}
				trueMaxN, prevCell := 0, -1
				var sumUs int64
				lo, hi := ords[0], ords[0]
				for _, cc := range ch.Cells {
					if cc.Cell <= prevCell {
						t.Fatalf("iter %d chunk %d: cells not ascending (%d after %d)", iter, chi, cc.Cell, prevCell)
					}
					prevCell = cc.Cell
					if len(cc.EndSeqs) == 0 {
						t.Fatalf("iter %d chunk %d: cell %d present with 0 windows", iter, chi, cc.Cell)
					}
					if len(cc.IngestOffsets) != len(cc.EndSeqs) {
						t.Fatalf("iter %d chunk %d: cell %d offsets not 1:1", iter, chi, cc.Cell)
					}
					if cells[cc.Cell].N > trueMaxN {
						trueMaxN = cells[cc.Cell].N
					}
					sumUs += costUs(cells[cc.Cell].N) * int64(len(cc.EndSeqs))
				}
				for _, o := range ords {
					if o < lo {
						lo = o
					}
					if o > hi {
						hi = o
					}
				}
				if ch.MaxN != trueMaxN {
					t.Fatalf("iter %d chunk %d: MaxN %d, want %d", iter, chi, ch.MaxN, trueMaxN)
				}
				assertAscendingDedup(t, iter, chi, ch.UnionEndSeqs)
				if !equalInt64(ch.UnionEndSeqs, sortedDedupOrds(ords)) {
					t.Fatalf("iter %d chunk %d: UnionEndSeqs %v mismatch", iter, chi, ch.UnionEndSeqs)
				}
				if len(ords) > 1 {
					if span := (hi - lo) + ch.MaxN; span > maxSigs {
						t.Fatalf("iter %d chunk %d: union span %d > cap %d", iter, chi, span, maxSigs)
					}
					if sumUs > wallCapUs {
						t.Fatalf("iter %d chunk %d: summed compute %d > cap %d", iter, chi, sumUs, wallCapUs)
					}
				}
			}
		})
	}
}

func assertAscendingDedup(t *testing.T, iter, chi int, xs []int64) {
	t.Helper()
	for i := 1; i < len(xs); i++ {
		if xs[i] <= xs[i-1] {
			t.Fatalf("iter %d chunk %d: UnionEndSeqs not strictly ascending: %v", iter, chi, xs)
		}
	}
}

func sortedDedupOrds(ords []int) []int64 {
	seen := map[int64]bool{}
	var out []int64
	for _, o := range ords {
		s := int64(o) * 10
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	for i := 1; i < len(out); i++ {
		for j := i; j > 0 && out[j] < out[j-1]; j-- {
			out[j], out[j-1] = out[j-1], out[j]
		}
	}
	return out
}
