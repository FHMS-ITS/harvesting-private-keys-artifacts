package dispatch

import (
	"context"
	"fmt"
	"log/slog"
	"sync"
	"sync/atomic"
	"time"

	"google.golang.org/protobuf/proto"

	"bn/internal/pgstore"
	v1 "bn/schemas/gen/go/biased_nonces/v1"
)

type Doorbell interface {
	C() <-chan struct{}
}

type Metrics interface {
	ThresholdCrossed(biasClass string, n int)
	Backpressured(reason string)
	ShardFailed()
	PoisonWindow(source string, dropped int)
	OrphanAxis(n int)
	PublishedBytes(source, windowMode string, bytes int)
	BoundaryOverlap(source string, sigs int)
}

const claimTimeout = 10 * time.Second

const shardWarnInterval = 30 * time.Second

type Config struct {
	ClaimBatch      int
	BandSize        int
	Lease           time.Duration
	MaxRounds       int
	PollInterval    time.Duration
	MinPollInterval time.Duration
	JobsPerMessage  int
	BatchBudgetUs   int64
	MaxJobBytes     int
}

type Worker struct {
	pg          *pgstore.Store
	publishers  []Publisher
	doorbell    Doorbell
	metrics     Metrics
	cfg         Config
	log         *slog.Logger
	concurrency int
	shardCursor atomic.Int64
	shardWarnAt [pgstore.PendingScheduleShardModulus]atomic.Int64
}

func NewWorker(pg *pgstore.Store, publishers []Publisher, doorbell Doorbell, metrics Metrics, cfg Config, log *slog.Logger) (*Worker, error) {
	switch {
	case pg == nil || doorbell == nil || metrics == nil || log == nil:
		return nil, fmt.Errorf("dispatch worker: pg, doorbell, metrics and log are required")
	case len(publishers) < 1:
		return nil, fmt.Errorf("dispatch worker: at least one publisher is required")
	case cfg.ClaimBatch < 1:
		return nil, fmt.Errorf("dispatch worker: claim batch must be >= 1, got %d", cfg.ClaimBatch)
	case cfg.BandSize < 1:
		return nil, fmt.Errorf("dispatch worker: band size must be >= 1, got %d", cfg.BandSize)
	case cfg.Lease <= 0:
		return nil, fmt.Errorf("dispatch worker: lease must be > 0, got %s", cfg.Lease)
	case cfg.MaxRounds < 1:
		return nil, fmt.Errorf("dispatch worker: max rounds must be >= 1, got %d", cfg.MaxRounds)
	case cfg.PollInterval <= 0:
		return nil, fmt.Errorf("dispatch worker: poll interval must be > 0, got %s", cfg.PollInterval)
	case cfg.MinPollInterval <= 0:
		return nil, fmt.Errorf("dispatch worker: min poll interval must be > 0, got %s", cfg.MinPollInterval)
	case cfg.MinPollInterval > cfg.PollInterval:
		return nil, fmt.Errorf("dispatch worker: min poll interval (%s) must be <= poll interval (%s)", cfg.MinPollInterval, cfg.PollInterval)
	case cfg.JobsPerMessage < 1:
		return nil, fmt.Errorf("dispatch worker: jobs per message must be >= 1, got %d", cfg.JobsPerMessage)
	case cfg.BatchBudgetUs < 1:
		return nil, fmt.Errorf("dispatch worker: batch budget µs must be >= 1, got %d", cfg.BatchBudgetUs)
	case cfg.MaxJobBytes < 1:
		return nil, fmt.Errorf("dispatch worker: max job bytes must be >= 1, got %d", cfg.MaxJobBytes)
	}
	return &Worker{pg: pg, publishers: publishers, doorbell: doorbell, metrics: metrics, cfg: cfg, log: log, concurrency: len(publishers)}, nil
}

func debounceRemaining(lastSweep time.Time, floor time.Duration, now time.Time) time.Duration {
	if lastSweep.IsZero() {
		return 0
	}
	if elapsed := now.Sub(lastSweep); elapsed < floor {
		return floor - elapsed
	}
	return 0
}

func (w *Worker) Run(ctx context.Context) error {
	poll := time.NewTicker(w.cfg.PollInterval)
	defer poll.Stop()
	var lastSweep time.Time
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		if wait := debounceRemaining(lastSweep, w.cfg.MinPollInterval, time.Now()); wait > 0 {
			t := time.NewTimer(wait)
			select {
			case <-ctx.Done():
				t.Stop()
				return ctx.Err()
			case <-t.C:
			}
		}
		lastSweep = time.Now()
		crossings, err := w.Sweep(ctx)
		for biasClass, n := range crossings {
			w.metrics.ThresholdCrossed(biasClass, n)
		}
		if err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			w.log.Warn("dispatch sweep failed; retrying next cycle", "err", err)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-w.doorbell.C():
		case <-poll.C:
		}
	}
}

func (w *Worker) Sweep(ctx context.Context) (pgstore.ScheduleCrossings, error) {
	sweepCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	var (
		mu          sync.Mutex
		crossings   = pgstore.ScheduleCrossings{}
		emptyStreak int64
	)

	var wg sync.WaitGroup
	wg.Add(w.concurrency)
	for g := 0; g < w.concurrency; g++ {
		pub := w.publishers[g]
		go func() {
			defer wg.Done()
			for {
				if sweepCtx.Err() != nil {
					return
				}
				shard := int(w.shardCursor.Add(1)-1) % pgstore.PendingScheduleShardModulus
				n, cr, bp, err := w.dispatchShard(ctx, shard, pub)
				if len(cr) > 0 {
					mu.Lock()
					for biasClass, c := range cr {
						crossings[biasClass] += c
					}
					mu.Unlock()
				}
				if err != nil {
					if ctx.Err() != nil {
						return
					}
					w.metrics.ShardFailed()
					if now := time.Now().UnixNano(); now-w.shardWarnAt[shard].Load() >= int64(shardWarnInterval) {
						w.shardWarnAt[shard].Store(now)
						w.log.Warn("dispatch shard failed; isolating it and continuing", "shard", shard, "err", err)
					}
					if atomic.AddInt64(&emptyStreak, 1) >= int64(pgstore.PendingScheduleShardModulus) {
						cancel()
						return
					}
					continue
				}
				if bp == bpFull {
					cancel()
					return
				}
				if bp == bpNone && n > 0 {
					atomic.StoreInt64(&emptyStreak, 0)
				} else if atomic.AddInt64(&emptyStreak, 1) >= int64(pgstore.PendingScheduleShardModulus) {
					cancel()
					return
				}
			}
		}()
	}
	wg.Wait()

	return crossings, ctx.Err()
}

type axisState struct {
	axis pgstore.DispatchAxis
	plan *pgstore.DispatchAxisPlan
	last int64
	seq  int64
	done bool
}

type backpressure int

const (
	bpNone backpressure = iota
	bpFull
	bpNack
)

func (w *Worker) dispatchShard(ctx context.Context, shard int, pub Publisher) (int, pgstore.ScheduleCrossings, backpressure, error) {
	crossings := pgstore.ScheduleCrossings{}
	claimCtx, cancelClaim := context.WithTimeout(ctx, claimTimeout)
	claimed, err := w.pg.ClaimScheduleBatch(claimCtx, shard, w.cfg.ClaimBatch, w.cfg.Lease)
	cancelClaim()
	if err != nil {
		return 0, crossings, bpNone, fmt.Errorf("claim shard %d: %w", shard, err)
	}
	if len(claimed) == 0 {
		return 0, crossings, bpNone, nil
	}
	axes, orphans, err := w.pg.LoadDispatchAxes(ctx, claimed)
	if err != nil {
		return 0, crossings, bpNone, err
	}
	orphansDeleted := 0
	if len(orphans) > 0 {
		deleted, err := w.pg.DeleteOrphanAxes(ctx, orphans)
		if err != nil {
			return len(axes), crossings, bpNone, fmt.Errorf("delete orphan axes (shard %d): %w", shard, err)
		}
		for _, d := range deleted {
			w.log.Warn("deleted orphaned schedule axis (no bn.pubkeys row)",
				"key_id", d.KeyID, "source", d.Source, "claim_id", d.ClaimID, "shard", shard)
		}
		w.metrics.OrphanAxis(len(deleted))
		orphansDeleted = len(deleted)
	}

	var work []*axisState
	var noWork []*axisState
	for _, ax := range axes {
		plan, err := w.pg.PlanDispatchAxis(ctx, ax)
		if err != nil {
			return len(axes), crossings, bpNone, err
		}
		st := &axisState{axis: ax, plan: plan, last: ax.LastScheduled, seq: ax.DispatchedSeq}
		if plan.HasWork() {
			work = append(work, st)
		} else {
			noWork = append(noWork, st)
		}
	}

	if err := w.finalizeNoWork(ctx, noWork); err != nil {
		return len(axes), crossings, bpNone, err
	}

	for round := 0; round < w.cfg.MaxRounds; round++ {
		active := activeStates(work)
		if len(active) == 0 {
			break
		}
		bp, err := w.dispatchRound(ctx, active, pub, crossings)
		if err != nil {
			return len(axes), crossings, bpNone, err
		}
		if bp != bpNone {
			w.releaseUnfinished(ctx, work)
			return len(axes) + orphansDeleted, crossings, bp, nil
		}
	}
	w.releaseUnfinished(ctx, work)
	return len(axes) + orphansDeleted, crossings, bpNone, nil
}

func (w *Worker) dispatchRound(ctx context.Context, active []*axisState, pub Publisher, crossings pgstore.ScheduleCrossings) (backpressure, error) {
	endOrd := make([]int64, len(active))
	endSeq := make([]int64, len(active))
	roundDone := make([]bool, len(active))
	var toFetch []int
	for i, st := range active {
		if st.last >= st.axis.Count {
			roundDone[i], endOrd[i], endSeq[i] = true, st.axis.Count, st.seq
			continue
		}
		toFetch = append(toFetch, i)
	}

	var jobs []pgstore.DispatchJob
	roundCrossings := pgstore.ScheduleCrossings{}
	roundOverlap := map[string]int{}
	if len(toFetch) > 0 {
		clear, err := pub.Reserve(ctx)
		if err != nil {
			return bpNone, err
		}
		if !clear {
			w.metrics.Backpressured("full")
			return bpFull, nil
		}
		reqs := make([]pgstore.SeqBandReq, len(toFetch))
		for k, i := range toFetch {
			st := active[i]
			limit := w.cfg.BandSize
			if rem := int(st.axis.Count - st.last); rem < limit {
				limit = rem
			}
			reqs[k] = pgstore.SeqBandReq{KeyID: st.axis.KeyID, Source: st.axis.Source, AfterSeq: st.seq, Limit: limit}
		}
		bands, err := w.pg.FetchSeqBands(ctx, reqs)
		if err != nil {
			return bpNone, err
		}
		for k, i := range toFetch {
			st := active[i]
			band := bands[k]
			if len(band) == 0 {
				roundDone[i], endOrd[i], endSeq[i] = true, st.axis.Count, st.seq
				continue
			}
			pjobs, cr, overlap, err := st.plan.PlaceBatch(st.axis, band, st.last)
			if err != nil {
				return bpNone, err
			}
			for bc, n := range cr {
				roundCrossings[bc] += n
			}
			roundOverlap[st.axis.Source] += overlap
			jobs = append(jobs, pjobs...)
			endOrd[i] = st.last + int64(len(band))
			endSeq[i] = band[len(band)-1]
			roundDone[i] = endOrd[i] >= st.axis.Count
		}
	}

	if len(jobs) > 0 {
		nacked, err := w.publishJobs(ctx, jobs, pub)
		if err != nil {
			return bpNone, err
		}
		if nacked {
			w.metrics.Backpressured("nack")
			return bpNack, nil
		}
	}

	var advances []pgstore.DispatchAdvance
	var advStates []*axisState
	var finals []pgstore.DispatchFinal
	var finalStates []*axisState
	for i, st := range active {
		if roundDone[i] {
			finals = append(finals, pgstore.DispatchFinal{KeyID: st.axis.KeyID, Source: st.axis.Source, ClaimID: st.axis.ClaimID, EndOrdinal: endOrd[i], EndSeq: endSeq[i]})
			finalStates = append(finalStates, st)
		} else {
			advances = append(advances, pgstore.DispatchAdvance{KeyID: st.axis.KeyID, Source: st.axis.Source, ClaimID: st.axis.ClaimID, EndOrdinal: endOrd[i], EndSeq: endSeq[i]})
			advStates = append(advStates, st)
		}
	}
	if len(advances) > 0 {
		if err := w.pg.AdvanceDispatchCursors(ctx, advances); err != nil {
			return bpNone, err
		}
		for k, st := range advStates {
			st.last, st.seq = advances[k].EndOrdinal, advances[k].EndSeq
		}
	}
	if len(finals) > 0 {
		if _, _, err := w.pg.FinalizeDispatchAxes(ctx, finals); err != nil {
			return bpNone, err
		}
		for _, st := range finalStates {
			st.done = true
		}
	}
	for bc, n := range roundCrossings {
		crossings[bc] += n
	}
	for src, n := range roundOverlap {
		if n > 0 {
			w.metrics.BoundaryOverlap(src, n)
		}
	}
	return bpNone, nil
}

func (w *Worker) publishJobs(ctx context.Context, jobs []pgstore.DispatchJob, pub Publisher) (bool, error) {
	drained := make([]pgstore.DrainedJob, len(jobs))
	ns := make([]int, len(jobs))
	for i, j := range jobs {
		drained[i] = pgstore.DrainedJob{KeyID: j.KeyID, Source: j.Source, WindowEndSeqs: j.UnionEndSeqs}
		ns[i] = j.MaxN
	}
	pools, err := w.pg.FetchOutboxJobSignatures(ctx, drained, ns)
	if err != nil {
		return false, err
	}
	built := make([]*v1.AttackJob, 0, len(jobs))
	for i, j := range jobs {
		aj, stale, mode, err := w.pg.BuildDispatchWindowJob(j, pools[i].Pool)
		if err != nil {
			return false, err
		}
		if stale > 0 {
			w.metrics.PoisonWindow(j.Source, stale)
			w.log.Warn("dropped stale windows from a dispatch job (signatures deleted after scheduling); dispatched the buildable rest",
				"key_id", j.KeyID, "source", j.Source, "stale_windows", stale)
		}
		if aj == nil {
			continue
		}
		w.metrics.PublishedBytes(j.Source, mode, proto.Size(aj))
		built = append(built, aj)
	}
	if len(built) == 0 {
		return false, nil
	}
	bodies, err := pgstore.PackJobs(built, w.cfg.JobsPerMessage, w.cfg.BatchBudgetUs, w.cfg.MaxJobBytes)
	if err != nil {
		return false, err
	}
	return pub.Publish(ctx, bodies)
}

func (w *Worker) finalizeNoWork(ctx context.Context, noWork []*axisState) error {
	if len(noWork) == 0 {
		return nil
	}
	axes := make([]pgstore.ClaimedAxis, len(noWork))
	for i, st := range noWork {
		axes[i] = pgstore.ClaimedAxis{KeyID: st.axis.KeyID, Source: st.axis.Source, ClaimID: st.axis.ClaimID}
		st.done = true
	}
	if _, err := w.pg.FinalizeNoWorkAxes(ctx, axes); err != nil {
		return err
	}
	return nil
}

func (w *Worker) releaseUnfinished(ctx context.Context, states []*axisState) {
	var rel []pgstore.ClaimedAxis
	for _, st := range states {
		if !st.done {
			rel = append(rel, pgstore.ClaimedAxis{KeyID: st.axis.KeyID, Source: st.axis.Source, ClaimID: st.axis.ClaimID})
		}
	}
	if len(rel) == 0 {
		return
	}
	if err := w.pg.ReleaseScheduleLeases(ctx, rel); err != nil && ctx.Err() == nil {
		w.log.Warn("release dispatch leases failed; they will expire", "err", err, "axes", len(rel))
	}
}

func activeStates(states []*axisState) []*axisState {
	var active []*axisState
	for _, st := range states {
		if !st.done {
			active = append(active, st)
		}
	}
	return active
}
