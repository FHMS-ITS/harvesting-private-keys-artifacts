package pgstore

import (
	"fmt"

	"bn/internal/window"
	v1 "bn/schemas/gen/go/biased_nonces/v1"
)

func admitWindowsFromSeqs(seqs []int64, count int64, n int, plan WindowPlan, watermark int64, keyID int64, source string) ([]admittedWindow, error) {
	offsets, err := window.Windows(plan.Mode, int(count), n, plan.Stride)
	if err != nil {
		return nil, fmt.Errorf("enumerate windows (key_id=%d n=%d): %w", keyID, n, err)
	}
	windows := make([]admittedWindow, 0, len(offsets))
	for _, off := range offsets {
		j := off + n
		if int64(j) <= watermark {
			continue
		}
		if j > len(seqs) {
			return nil, fmt.Errorf(
				"window ending ordinal %d has no ingest_seq (key_id=%d source=%q count=%d, %d signatures)",
				j, keyID, source, count, len(seqs))
		}
		windows = append(windows, admittedWindow{ord: j, seq: seqs[j-1]})
	}
	return windows, nil
}

func windowChunksFromSeqs(seqs []int64, count int64, n int, plan WindowPlan, watermark int64, keyID int64, source string) ([]windowChunk, error) {
	windows, err := admitWindowsFromSeqs(seqs, count, n, plan, watermark, keyID, source)
	if err != nil {
		return nil, err
	}
	return chunkLiveSlideWindows(windows, n), nil
}

func EmbedWindowedJobFromPool(job *v1.AttackJob, pool []SeqSigRow, endSeqs []int64, ingestOffsets []uint32, n int, keyID int64, source string) error {
	if len(pool) == 0 {
		return fmt.Errorf(
			"no signatures for windowed key_id=%d source=%q (n=%d, %d windows): scheduled windows with no backing signatures",
			keyID, source, n, len(endSeqs))
	}
	if len(ingestOffsets) != len(endSeqs) {
		return fmt.Errorf(
			"windowed key_id=%d source=%q: %d global ingest offsets for %d windows (must be 1:1) — scheduling bug",
			keyID, source, len(ingestOffsets), len(endSeqs))
	}
	if len(job.Params) != 1 {
		return fmt.Errorf("windowed key_id=%d source=%q: embed expects exactly one param, got %d", keyID, source, len(job.Params))
	}
	offsets, err := windowArrayOffsets(pool, endSeqs, n)
	if err != nil {
		return fmt.Errorf("windowed key_id=%d source=%q: %w", keyID, source, err)
	}
	embedded := make([]*v1.EmbeddedSig, len(pool))
	for i, sig := range pool {
		embedded[i] = &v1.EmbeddedSig{R: sig.R, S: sig.S, MsgHash: sig.MsgHash}
	}
	job.Signatures = embedded
	job.Params[0].WindowOffsets = offsets
	job.Params[0].WindowIngestOffsets = ingestOffsets
	return nil
}

func windowArrayOffsets(pool []SeqSigRow, endSeqs []int64, n int) ([]uint32, error) {
	idxBySeq := make(map[int64]int, len(pool))
	for i, sig := range pool {
		idxBySeq[sig.IngestSeq] = i
	}
	offsets := make([]uint32, len(endSeqs))
	for i, endSeq := range endSeqs {
		endIdx, ok := idxBySeq[endSeq]
		if !ok {
			return nil, fmt.Errorf("window end ingest_seq %d not in the fetched pool", endSeq)
		}
		start := endIdx - (n - 1)
		if start < 0 || start+n > len(pool) {
			return nil, fmt.Errorf(
				"window ending at seq %d (index %d, n=%d) does not fit the %d-signature pool",
				endSeq, endIdx, n, len(pool))
		}
		offsets[i] = uint32(start)
	}
	return offsets, nil
}

type embedCell struct {
	Param         *v1.AttackParam
	EndSeqs       []int64
	IngestOffsets []uint32
	N             int
	Mode          window.Mode
}

func EmbedSharedPoolJob(job *v1.AttackJob, pool []SeqSigRow, cells []embedCell, keyID int64, source string) (stale int, mode string, err error) {
	idxBySeq := make(map[int64]int, len(pool))
	for i, sig := range pool {
		idxBySeq[sig.IngestSeq] = i
	}
	var modes []window.Mode
	for _, c := range cells {
		if len(c.IngestOffsets) != len(c.EndSeqs) {
			return 0, "", fmt.Errorf(
				"windowed key_id=%d source=%q: %d ingest offsets for %d windows (must be 1:1) — scheduling bug",
				keyID, source, len(c.IngestOffsets), len(c.EndSeqs))
		}
		keptOffsets := make([]uint32, 0, len(c.EndSeqs))
		keptIngest := make([]uint32, 0, len(c.EndSeqs))
		for i, endSeq := range c.EndSeqs {
			endIdx, ok := idxBySeq[endSeq]
			if !ok {
				stale++
				continue
			}
			start := endIdx - (c.N - 1)
			if start < 0 || start+c.N > len(pool) {
				stale++
				continue
			}
			keptOffsets = append(keptOffsets, uint32(start))
			keptIngest = append(keptIngest, c.IngestOffsets[i])
		}
		if len(keptOffsets) == 0 {
			continue
		}
		c.Param.WindowOffsets = keptOffsets
		c.Param.WindowIngestOffsets = keptIngest
		job.Params = append(job.Params, c.Param)
		modes = append(modes, c.Mode)
	}
	if len(job.Params) == 0 {
		return stale, "", nil
	}
	embedded := make([]*v1.EmbeddedSig, len(pool))
	for i, sig := range pool {
		embedded[i] = &v1.EmbeddedSig{R: sig.R, S: sig.S, MsgHash: sig.MsgHash}
	}
	job.Signatures = embedded
	return stale, publishedMode(modes), nil
}

func publishedMode(modes []window.Mode) string {
	if len(modes) == 0 {
		return ""
	}
	first := modes[0]
	for _, m := range modes[1:] {
		if m != first {
			return "mixed"
		}
	}
	return string(first)
}
