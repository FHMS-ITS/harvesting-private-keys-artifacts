package pgstore

const (
	liveSlideCostCubicUs      = 2
	liveSlideMinWindowsPerJob = 1
)

var (
	liveSlideJobTargetMs     = 600_000
	liveSlideMaxEmbeddedSigs = 600_000
)

func SetLiveSlideCaps(jobTargetMs, maxEmbeddedSigs int) {
	liveSlideJobTargetMs, liveSlideMaxEmbeddedSigs = jobTargetMs, maxEmbeddedSigs
}

func LiveSlideJobTargetMs() int     { return liveSlideJobTargetMs }
func LiveSlideMaxEmbeddedSigs() int { return liveSlideMaxEmbeddedSigs }

type admittedWindow struct {
	ord int
	seq int64
}

func costUs(signatureCount int) int64 {
	d := int64(signatureCount) + 1
	return liveSlideCostCubicUs * d * d * d
}

func kWallWindows(n int) int {
	k := int64(liveSlideJobTargetMs) * 1000 / costUs(n)
	if k < liveSlideMinWindowsPerJob {
		return liveSlideMinWindowsPerJob
	}
	return int(k)
}

type windowChunk struct {
	EndSeqs       []int64
	IngestOffsets []uint32
}

func chunkLiveSlideWindows(windows []admittedWindow, n int) []windowChunk {
	if len(windows) == 0 {
		return nil
	}
	kWall := kWallWindows(n)
	var chunks []windowChunk
	var cur windowChunk
	var firstOrd int
	for _, w := range windows {
		if len(cur.EndSeqs) > 0 {
			span := w.ord - firstOrd + n
			if len(cur.EndSeqs) >= kWall || span > liveSlideMaxEmbeddedSigs {
				chunks = append(chunks, cur)
				cur = windowChunk{}
			}
		}
		if len(cur.EndSeqs) == 0 {
			firstOrd = w.ord
		}
		cur.EndSeqs = append(cur.EndSeqs, w.seq)
		cur.IngestOffsets = append(cur.IngestOffsets, uint32(w.ord-n))
	}
	return append(chunks, cur)
}

type jointCellWindows struct {
	N       int
	Windows []admittedWindow
}

type jointChunkCell struct {
	Cell          int
	EndSeqs       []int64
	IngestOffsets []uint32
}

type jointChunk struct {
	Cells        []jointChunkCell
	UnionEndSeqs []int64
	MaxN         int
}

func jointChunkWindows(cells []jointCellWindows) ([]jointChunk, int) {
	wallCapUs := int64(liveSlideJobTargetMs) * 1000

	cursor := make([]int, len(cells))
	nextCell := func() int {
		best := -1
		var bestOrd int
		for ci := range cells {
			if cursor[ci] >= len(cells[ci].Windows) {
				continue
			}
			ord := cells[ci].Windows[cursor[ci]].ord
			if best == -1 || ord < bestOrd {
				best, bestOrd = ci, ord
			}
		}
		return best
	}

	var chunks []jointChunk
	var overlap int

	perCell := make([][]admittedWindow, len(cells))
	var count int
	var minOrd, maxOrd, maxN int
	var costUsSum int64
	havePrev := false
	var prevPoolEndOrd int

	flush := func() {
		if count == 0 {
			return
		}
		if havePrev {
			poolStartOrd := minOrd - maxN + 1
			if ov := prevPoolEndOrd - poolStartOrd + 1; ov > 0 {
				overlap += ov
			}
		}
		var chunkCells []jointChunkCell
		var union []int64
		for ci := range perCell {
			ws := perCell[ci]
			if len(ws) == 0 {
				continue
			}
			endSeqs := make([]int64, len(ws))
			ingest := make([]uint32, len(ws))
			for k, w := range ws {
				endSeqs[k] = w.seq
				ingest[k] = uint32(w.ord - cells[ci].N)
			}
			chunkCells = append(chunkCells, jointChunkCell{Cell: ci, EndSeqs: endSeqs, IngestOffsets: ingest})
		}
		union = mergeDedupEndSeqs(chunkCells)
		chunks = append(chunks, jointChunk{Cells: chunkCells, UnionEndSeqs: union, MaxN: maxN})

		havePrev, prevPoolEndOrd = true, maxOrd
		perCell = make([][]admittedWindow, len(cells))
		count, minOrd, maxOrd, maxN, costUsSum = 0, 0, 0, 0, 0
	}

	for {
		ci := nextCell()
		if ci == -1 {
			break
		}
		w := cells[ci].Windows[cursor[ci]]
		cursor[ci]++
		n := cells[ci].N
		if count > 0 {
			tentativeMaxN := maxN
			if n > tentativeMaxN {
				tentativeMaxN = n
			}
			span := (w.ord - minOrd) + tentativeMaxN
			if span > liveSlideMaxEmbeddedSigs || costUsSum+costUs(n) > wallCapUs {
				flush()
			}
		}
		if count == 0 {
			minOrd = w.ord
		}
		perCell[ci] = append(perCell[ci], w)
		if w.ord > maxOrd {
			maxOrd = w.ord
		}
		if n > maxN {
			maxN = n
		}
		costUsSum += costUs(n)
		count++
	}
	flush()
	return chunks, overlap
}

func mergeDedupEndSeqs(cells []jointChunkCell) []int64 {
	cursor := make([]int, len(cells))
	var out []int64
	for {
		best := -1
		var bestSeq int64
		for i := range cells {
			if cursor[i] >= len(cells[i].EndSeqs) {
				continue
			}
			s := cells[i].EndSeqs[cursor[i]]
			if best == -1 || s < bestSeq {
				best, bestSeq = i, s
			}
		}
		if best == -1 {
			break
		}
		cursor[best]++
		if len(out) == 0 || out[len(out)-1] != bestSeq {
			out = append(out, bestSeq)
		}
	}
	return out
}
