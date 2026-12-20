package pgstore

import (
	"context"
	"fmt"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"bn/internal/outbox"
	"bn/internal/window"
	v1 "bn/schemas/gen/go/biased_nonces/v1"
)

type DispatchCell struct {
	Param         outbox.Param
	EndSeqs       []int64
	IngestOffsets []uint32
	N             int
	Mode          window.Mode
}

type DispatchJob struct {
	Pubkey       []byte
	KeyID        int64
	Curve        v1.Curve
	Algo         v1.Algo
	Source       string
	Cells        []DispatchCell
	UnionEndSeqs []int64
	MaxN         int
}

type collectedCell struct {
	param outbox.Param
	n     int
	mode  window.Mode
}

func buildSharedPoolJobs(pubkey []byte, keyID int64, curve v1.Curve, algo v1.Algo, source string, collected []collectedCell, chunks []jointChunk) []DispatchJob {
	var jobs []DispatchJob
	for _, ch := range chunks {
		cells := make([]DispatchCell, len(ch.Cells))
		for k, cc := range ch.Cells {
			src := collected[cc.Cell]
			cells[k] = DispatchCell{
				Param: src.param, EndSeqs: cc.EndSeqs, IngestOffsets: cc.IngestOffsets, N: src.n, Mode: src.mode,
			}
		}
		jobs = append(jobs, DispatchJob{
			Pubkey: pubkey, KeyID: keyID, Curve: curve, Algo: algo, Source: source,
			Cells: cells, UnionEndSeqs: ch.UnionEndSeqs, MaxN: ch.MaxN,
		})
	}
	return jobs
}

type DispatchAxisPlan struct {
	crosses []Cross
	planFor func(biasType, position string) (WindowPlan, bool)
}

func (p *DispatchAxisPlan) HasWork() bool { return p != nil && len(p.crosses) > 0 }

func (s *Store) PlanDispatchAxis(ctx context.Context, axis DispatchAxis) (*DispatchAxisPlan, error) {
	if axis.Status != statusActive || axis.Count <= 0 {
		return &DispatchAxisPlan{}, nil
	}
	crosses, err := s.thresholdCrosses(ctx, s.pool, axis.Pubkey, axis.Curve, axis.Algo, axis.Source, axis.Normalized, 0, axis.Count)
	if err != nil {
		return nil, err
	}
	snap := s.targetingSnapshot()
	var constituents []string
	if axis.Source == PooledSource {
		constituents, err = s.pooledConstituentSources(ctx, s.pool, axis.Pubkey)
		if err != nil {
			return nil, err
		}
	}
	source := axis.Source
	planFor := func(biasType, position string) (WindowPlan, bool) {
		if source == PooledSource {
			return pooledWindowPlan(constituents, snap, biasType, position)
		}
		return snap.windowPlan(source, biasType, position)
	}
	return &DispatchAxisPlan{crosses: crosses, planFor: planFor}, nil
}

func (p *DispatchAxisPlan) PlaceBatch(axis DispatchAxis, band []int64, lastScheduled int64) ([]DispatchJob, ScheduleCrossings, int, error) {
	if len(band) == 0 || len(p.crosses) == 0 {
		return nil, nil, 0, nil
	}
	batchEnd := lastScheduled + int64(len(band))
	crossings := ScheduleCrossings{}
	var collected []collectedCell
	var cellWindows []jointCellWindows
	for _, c := range p.crosses {
		n := c.SignatureCount
		if int64(n) > lastScheduled && int64(n) <= batchEnd {
			for _, bc := range c.BiasClasses {
				crossings[bc]++
			}
		}
		for _, prm := range c.Params {
			biasType, position, err := paramTargetingClass(prm.BiasType, prm.BiasPosition)
			if err != nil {
				return nil, nil, 0, err
			}
			plan, ok := p.planFor(biasType, position)
			if !ok {
				continue
			}
			if (plan.Mode == window.Tile2 || plan.Mode == window.TileHalf) && n < 2 {
				return nil, nil, 0, fmt.Errorf(
					"dispatch plan (key_id=%d source=%q): window mode %s requires n >= 2, got n=%d",
					axis.KeyID, axis.Source, plan.Mode, n)
			}
			var admitted []admittedWindow
			for i, seq := range band {
				j := lastScheduled + 1 + int64(i)
				off := j - int64(n)
				if off < 0 {
					continue
				}
				if !window.Admits(plan.Mode, int(off), n, plan.Stride) {
					continue
				}
				admitted = append(admitted, admittedWindow{ord: int(j), seq: seq})
			}
			if len(admitted) == 0 {
				continue
			}
			collected = append(collected, collectedCell{param: prm, n: n, mode: plan.Mode})
			cellWindows = append(cellWindows, jointCellWindows{N: n, Windows: admitted})
		}
	}
	chunks, overlap := jointChunkWindows(cellWindows)
	jobs := buildSharedPoolJobs(axis.Pubkey, axis.KeyID, axis.Curve, axis.Algo, axis.Source, collected, chunks)
	return jobs, crossings, overlap, nil
}

type SeqBandReq struct {
	KeyID    int64
	Source   string
	AfterSeq int64
	Limit    int
}

func (s *Store) FetchSeqBands(ctx context.Context, reqs []SeqBandReq) ([][]int64, error) {
	if len(reqs) == 0 {
		return nil, nil
	}
	batch := &pgx.Batch{}
	for i, r := range reqs {
		if r.KeyID <= 0 || r.Source == "" || r.Limit <= 0 {
			return nil, fmt.Errorf("fetch seq bands: req %d key_id/source/limit required (got key_id=%d source=%q limit=%d)", i, r.KeyID, r.Source, r.Limit)
		}
		if r.Source == PooledSource {
			batch.Queue(seqBandAfterPooledSQL, r.KeyID, r.AfterSeq, r.Limit)
		} else {
			batch.Queue(seqBandAfterPerSourceSQL, r.KeyID, r.Source, r.AfterSeq, r.Limit)
		}
	}
	br := s.pool.SendBatch(ctx, batch)
	out := make([][]int64, len(reqs))
	var scanErr error
	for i := range reqs {
		rows, err := br.Query()
		if err != nil {
			if scanErr == nil {
				scanErr = fmt.Errorf("fetch seq band (key_id=%d source=%q): %w", reqs[i].KeyID, reqs[i].Source, err)
			}
			continue
		}
		var band []int64
		for rows.Next() {
			var seq int64
			if err := rows.Scan(&seq); err != nil {
				rows.Close()
				if scanErr == nil {
					scanErr = fmt.Errorf("scan seq band (key_id=%d): %w", reqs[i].KeyID, err)
				}
				break
			}
			band = append(band, seq)
		}
		rows.Close()
		if err := rows.Err(); err != nil && scanErr == nil {
			scanErr = fmt.Errorf("iterate seq band (key_id=%d): %w", reqs[i].KeyID, err)
		}
		out[i] = band
	}
	if closeErr := br.Close(); scanErr == nil && closeErr != nil {
		return nil, fmt.Errorf("close seq-band batch: %w", closeErr)
	}
	if scanErr != nil {
		return nil, scanErr
	}
	return out, nil
}

func (s *Store) BuildDispatchWindowJob(job DispatchJob, pool []SeqSigRow) (*v1.AttackJob, int, string, error) {
	cells := make([]embedCell, len(job.Cells))
	for i, c := range job.Cells {
		pb, err := c.Param.ToProto()
		if err != nil {
			return nil, 0, "", fmt.Errorf("build dispatch window job (key_id=%d): param %d: %w", job.KeyID, i, err)
		}
		cells[i] = embedCell{Param: pb, EndSeqs: c.EndSeqs, IngestOffsets: c.IngestOffsets, N: c.N, Mode: c.Mode}
	}
	jobID := uuid.New()
	aj := &v1.AttackJob{
		JobId:  jobID[:],
		Pubkey: job.Pubkey,
		Curve:  job.Curve,
		Algo:   job.Algo,
		Source: job.Source,
	}
	stale, mode, err := EmbedSharedPoolJob(aj, pool, cells, job.KeyID, job.Source)
	if err != nil {
		return nil, 0, "", fmt.Errorf("build dispatch window job (key_id=%d source=%q): %w", job.KeyID, job.Source, err)
	}
	if len(aj.Params) == 0 {
		return nil, stale, "", nil
	}
	return aj, stale, mode, nil
}
