package schedule

import (
	"context"
	"fmt"
	"log/slog"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/time/rate"
	"google.golang.org/protobuf/proto"

	"bn/internal/brokerpolicy"
	"bn/internal/pgstore"
	v1 "bn/schemas/gen/go/biased_nonces/v1"
)

const keyPageSize = 1000

const PoolConnReserve = 2

const maxScheduleBatchBytes = 16 << 20

const maxScheduleBatchMsgs = 1024

const maxScheduleFetchPoolRows = 2_000_000

const scheduleHeartbeatInterval = 30 * time.Second

type Store interface {
	SourceExists(ctx context.Context, source string) (bool, error)
	AxisNormalized(ctx context.Context, source string) (*bool, error)
	EstimateBackfillKeys(ctx context.Context, curve v1.Curve, algo v1.Algo, source string, afterKeyID int64, pubkeys [][]byte) (int64, error)
	ListBackfillKeys(ctx context.Context, curve v1.Curve, algo v1.Algo, source string, afterKeyID int64, limit int, pubkeys [][]byte) ([]pgstore.KeyTarget, error)
	ScheduleKeyChunks(ctx context.Context, kt pgstore.KeyTarget, curve v1.Curve, algo v1.Algo, source string, axisNormalized *bool) ([]pgstore.DispatchJob, int, int, error)
	FetchOutboxJobSignatures(ctx context.Context, jobs []pgstore.DrainedJob, ns []int) ([]pgstore.OutboxJobSigs, error)
	BuildDispatchWindowJob(job pgstore.DispatchJob, pool []pgstore.SeqSigRow) (*v1.AttackJob, int, string, error)
	ScheduleCursor(ctx context.Context, curve v1.Curve, algo v1.Algo, source string) (int64, error)
	AdvanceScheduleCursorAndCoverage(ctx context.Context, curve v1.Curve, algo v1.Algo, source string, keyID int64) error
}

var _ Store = (*pgstore.Store)(nil)

type Publisher interface {
	PublishBatch(ctx context.Context, payloads [][]byte) error
}

type BackpressureReporter interface {
	Backpressured() bool
}

type DamperProbeReporter interface {
	DamperProbeFailed() bool
}

type Options struct {
	Curve   v1.Curve
	Algo    v1.Algo
	Source  string
	Limit   int
	Rate    int
	Pubkeys [][]byte
	DryRun  bool
	Reset   bool

	Concurrency int

	Logger *slog.Logger

	pageSize int

	batchBytes int
	batchMsgs  int

	fetchPoolRows int64

	JobsPerMessage int
	BatchBudgetUs  int64
}

type Result struct {
	StartCursor         int64
	KeysScanned         int
	JobsPublished       int
	CellsScheduled      int
	WindowsScheduled    int
	BoundaryOverlapSigs int64
	LastCursor          int64
	DryRun              bool
	FullyScheduled      bool
}

func Run(ctx context.Context, store Store, pubs []Publisher, opts Options) (Result, error) {
	if opts.Source == "" {
		return Result{}, fmt.Errorf("schedule: --source is required")
	}
	if opts.Curve == v1.Curve_CURVE_UNSPECIFIED {
		return Result{}, fmt.Errorf("schedule: --curve is required")
	}
	if opts.Algo == v1.Algo_ALGO_UNSPECIFIED {
		return Result{}, fmt.Errorf("schedule: --algo is required")
	}
	if opts.JobsPerMessage < 1 {
		return Result{}, fmt.Errorf("schedule: jobs per message must be >= 1, got %d", opts.JobsPerMessage)
	}
	if opts.BatchBudgetUs < 1 {
		return Result{}, fmt.Errorf("schedule: batch budget µs must be >= 1, got %d", opts.BatchBudgetUs)
	}
	if opts.Concurrency < 0 {
		return Result{}, fmt.Errorf("schedule: --concurrency %d is negative; use 1 for serial or a positive key count", opts.Concurrency)
	}
	degree := opts.Concurrency
	if degree < 1 {
		degree = 1
	}
	switch ok, err := store.SourceExists(ctx, opts.Source); {
	case err != nil:
		return Result{}, err
	case !ok:
		return Result{}, fmt.Errorf("schedule: --source %q is not a registered source (a bn.sources extractor name or @pooled); check the spelling", opts.Source)
	}

	axisNorm, err := store.AxisNormalized(ctx, opts.Source)
	if err != nil {
		return Result{}, err
	}

	start, err := store.ScheduleCursor(ctx, opts.Curve, opts.Algo, opts.Source)
	if err != nil {
		return Result{}, err
	}
	if opts.Reset {
		start = 0
	}
	res := Result{StartCursor: start, LastCursor: start, DryRun: opts.DryRun}

	prog := &progress{}
	if opts.Logger != nil {
		var total int64
		if opts.Limit > 0 {
			total = int64(opts.Limit)
		} else if est, err := store.EstimateBackfillKeys(ctx, opts.Curve, opts.Algo, opts.Source, start, opts.Pubkeys); err != nil {
			opts.Logger.Warn("schedule: ETA key estimate failed; progress omits percent/ETA", "err", err)
		} else {
			total = est
		}
		stop := startHeartbeat(ctx, opts.Logger, pubs, prog, total, scheduleHeartbeatInterval)
		defer stop()
	}

	var limiter *rate.Limiter
	if opts.Rate > 0 {
		limiter = rate.NewLimiter(rate.Limit(opts.Rate), 1)
	}

	after := start
	for {
		page := keyPageSize
		if opts.pageSize > 0 {
			page = opts.pageSize
		}
		if opts.Limit > 0 {
			remaining := opts.Limit - res.KeysScanned
			if remaining <= 0 {
				break
			}
			if remaining < page {
				page = remaining
			}
		}
		keys, err := store.ListBackfillKeys(ctx, opts.Curve, opts.Algo, opts.Source, after, page, opts.Pubkeys)
		if err != nil {
			return res, err
		}
		if len(keys) == 0 {
			break
		}

		if degree == 1 {
			for _, kt := range keys {
				oc := scheduleOneKey(ctx, store, pubs[0], limiter, opts, kt, axisNorm, prog)
				if oc.err != nil {
					return res, oc.err
				}
				res.CellsScheduled += oc.cells
				res.JobsPublished += oc.jobs
				res.WindowsScheduled += oc.windows
				res.BoundaryOverlapSigs += int64(oc.overlap)
				res.KeysScanned++
				after = kt.KeyID
			}
			if !opts.DryRun {
				if err := store.AdvanceScheduleCursorAndCoverage(ctx, opts.Curve, opts.Algo, opts.Source, after); err != nil {
					return res, err
				}
				res.LastCursor = after
			}
		} else {
			outcomes := schedulePage(ctx, store, pubs, limiter, opts, keys, axisNorm, degree, prog)
			if ctxErr := ctx.Err(); ctxErr != nil {
				return res, ctxErr
			}
			prefix := len(keys)
			var firstErr error
			for i := range outcomes {
				if outcomes[i].err != nil {
					prefix, firstErr = i, outcomes[i].err
					break
				}
			}
			for i := 0; i < prefix; i++ {
				res.CellsScheduled += outcomes[i].cells
				res.JobsPublished += outcomes[i].jobs
				res.WindowsScheduled += outcomes[i].windows
				res.BoundaryOverlapSigs += int64(outcomes[i].overlap)
				res.KeysScanned++
			}
			if prefix > 0 {
				after = keys[prefix-1].KeyID
				if !opts.DryRun {
					if err := store.AdvanceScheduleCursorAndCoverage(ctx, opts.Curve, opts.Algo, opts.Source, after); err != nil {
						return res, err
					}
					res.LastCursor = after
				}
			}
			if firstErr != nil {
				return res, firstErr
			}
		}

		if len(keys) < page {
			break
		}
	}
	if !opts.DryRun && !opts.Reset && res.KeysScanned == 0 && start > 0 {
		res.FullyScheduled = true
	}
	return res, nil
}

type keyOutcome struct {
	cells   int
	jobs    int
	windows int
	overlap int
	err     error
}

func jobPoolRowEstimate(j pgstore.DispatchJob) int64 {
	if len(j.UnionEndSeqs) == 0 {
		return int64(j.MaxN)
	}
	return j.UnionEndSeqs[len(j.UnionEndSeqs)-1] - j.UnionEndSeqs[0] + int64(j.MaxN)
}

func scheduleOneKey(ctx context.Context, store Store, pub Publisher, limiter *rate.Limiter, opts Options, kt pgstore.KeyTarget, axisNormalized *bool, prog *progress) keyOutcome {
	jobs, cells, overlap, err := store.ScheduleKeyChunks(ctx, kt, opts.Curve, opts.Algo, opts.Source, axisNormalized)
	if err != nil {
		return keyOutcome{err: fmt.Errorf("schedule key (key_id=%d): %w", kt.KeyID, err)}
	}
	out := keyOutcome{cells: cells, jobs: len(jobs), overlap: overlap}
	for _, j := range jobs {
		for _, c := range j.Cells {
			out.windows += len(c.EndSeqs)
		}
	}
	if opts.DryRun {
		prog.jobsPublished.Add(int64(len(jobs)))
	} else if len(jobs) > 0 {
		maxBytes, maxMsgs := opts.batchBytes, opts.batchMsgs
		if maxBytes <= 0 {
			maxBytes = maxScheduleBatchBytes
		}
		if maxMsgs <= 0 {
			maxMsgs = maxScheduleBatchMsgs
		}
		group := make([]*v1.AttackJob, 0, min(len(jobs), maxMsgs))
		var groupBytes int
		flush := func() error {
			if len(group) == 0 {
				return nil
			}
			envelopes, err := pgstore.PackJobs(group, opts.JobsPerMessage, opts.BatchBudgetUs, brokerpolicy.MinPerShardCapBytes)
			if err != nil {
				return fmt.Errorf("pack jobs (key_id=%d, %d jobs): %w", kt.KeyID, len(group), err)
			}
			if err := pub.PublishBatch(ctx, envelopes); err != nil {
				return fmt.Errorf("publish batch (key_id=%d, %d jobs): %w", kt.KeyID, len(group), err)
			}
			prog.jobsPublished.Add(int64(len(group)))
			group = group[:0]
			groupBytes = 0
			return nil
		}
		maxFetchRows := opts.fetchPoolRows
		if maxFetchRows <= 0 {
			maxFetchRows = maxScheduleFetchPoolRows
		}
		for start := 0; start < len(jobs); {
			end := start
			var fetchRows int64
			for end < len(jobs) && end-start < maxMsgs {
				span := jobPoolRowEstimate(jobs[end])
				if end > start && fetchRows+span > maxFetchRows {
					break
				}
				fetchRows += span
				end++
			}
			batch := jobs[start:end]
			fetchJobs := make([]pgstore.DrainedJob, len(batch))
			ns := make([]int, len(batch))
			for i, j := range batch {
				fetchJobs[i] = pgstore.DrainedJob{KeyID: kt.KeyID, Source: opts.Source, WindowEndSeqs: j.UnionEndSeqs}
				ns[i] = j.MaxN
			}
			pools, err := store.FetchOutboxJobSignatures(ctx, fetchJobs, ns)
			if err != nil {
				return keyOutcome{err: fmt.Errorf("fetch window pools (key_id=%d): %w", kt.KeyID, err)}
			}
			for i, j := range batch {
				if limiter != nil {
					if err := limiter.Wait(ctx); err != nil {
						return keyOutcome{err: err}
					}
				}
				aj, stale, _, err := store.BuildDispatchWindowJob(j, pools[i].Pool)
				if err != nil {
					return keyOutcome{err: fmt.Errorf("build job (key_id=%d): %w", kt.KeyID, err)}
				}
				if stale > 0 {
					return keyOutcome{err: fmt.Errorf(
						"build job (key_id=%d source=%q): %d window(s) reference signatures absent from the fetched pool — ingest drift on the immutable retroactive path",
						kt.KeyID, opts.Source, stale)}
				}
				sz := proto.Size(aj)
				if len(group) > 0 && (groupBytes+sz > maxBytes || len(group) >= maxMsgs) {
					if err := flush(); err != nil {
						return keyOutcome{err: err}
					}
				}
				group = append(group, aj)
				groupBytes += sz
			}
			if err := flush(); err != nil {
				return keyOutcome{err: err}
			}
			start = end
		}
	}
	prog.keysScanned.Add(1)
	return out
}

func schedulePage(ctx context.Context, store Store, pubs []Publisher, limiter *rate.Limiter, opts Options, keys []pgstore.KeyTarget, axisNormalized *bool, degree int, prog *progress) []keyOutcome {
	outcomes := make([]keyOutcome, len(keys))
	idx := make(chan int)
	var wg sync.WaitGroup
	for w := 0; w < degree; w++ {
		wg.Add(1)
		pub := pubs[w%len(pubs)]
		go func(pub Publisher) {
			defer wg.Done()
			for i := range idx {
				outcomes[i] = scheduleOneKey(ctx, store, pub, limiter, opts, keys[i], axisNormalized, prog)
			}
		}(pub)
	}
	for i := range keys {
		idx <- i
	}
	close(idx)
	wg.Wait()
	return outcomes
}

type progress struct {
	keysScanned   atomic.Int64
	jobsPublished atomic.Int64
}

func startHeartbeat(ctx context.Context, log *slog.Logger, pubs []Publisher, prog *progress, total int64, interval time.Duration) func() {
	var reporters []BackpressureReporter
	var probeReporters []DamperProbeReporter
	for _, p := range pubs {
		if r, ok := p.(BackpressureReporter); ok {
			reporters = append(reporters, r)
		}
		if r, ok := p.(DamperProbeReporter); ok {
			probeReporters = append(probeReporters, r)
		}
	}
	stopCh := make(chan struct{})
	done := make(chan struct{})
	go func() {
		defer close(done)
		start := time.Now()
		t := time.NewTicker(interval)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-stopCh:
				return
			case <-t.C:
				bp := false
				probeFailed := false
				for _, r := range reporters {
					if r.Backpressured() {
						bp = true
					}
				}
				for _, r := range probeReporters {
					if r.DamperProbeFailed() {
						probeFailed = true
					}
				}
				attrs := progressLine(prog.keysScanned.Load(), total, prog.jobsPublished.Load(), time.Since(start), bp)
				if probeFailed {
					attrs = append(attrs, "damper_probe_failed", true)
				}
				log.Info("schedule: progress", attrs...)
			}
		}
	}()
	return func() {
		close(stopCh)
		<-done
	}
}

func progressLine(keysDone, total, jobs int64, elapsed time.Duration, backpressured bool) []any {
	attrs := []any{
		"keys", fmt.Sprintf("%d/%d", keysDone, total),
		"jobs", jobs,
		"backpressured", backpressured,
	}
	if total > 0 {
		pct := 100 * float64(keysDone) / float64(total)
		if pct > 100 {
			pct = 100
		}
		attrs = append(attrs, "pct", fmt.Sprintf("%.1f", pct))
	}
	secs := elapsed.Seconds()
	if secs > 0 {
		keysPerSec := float64(keysDone) / secs
		jobsPerSec := float64(jobs) / secs
		attrs = append(attrs,
			"jobs_per_sec", fmt.Sprintf("%.1f", jobsPerSec),
			"keys_per_sec", fmt.Sprintf("%.1f", keysPerSec))
		if total > 0 && keysDone > 0 && keysDone < total {
			etaSecs := float64(total-keysDone) / keysPerSec
			eta := time.Duration(etaSecs * float64(time.Second)).Round(time.Second)
			attrs = append(attrs, "eta", eta.String())
		}
	}
	return attrs
}
