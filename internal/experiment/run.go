package experiment

import (
	"context"
	"fmt"
	"time"

	"github.com/google/uuid"

	"bn/internal/outbox"
	"bn/internal/params"
	"bn/internal/pgstore"
	"bn/internal/window"
	v1 "bn/schemas/gen/go/biased_nonces/v1"
)

const PooledSource = "@pooled"

type dispatchStore interface {
	SourceNormalized(ctx context.Context, source string) (bool, error)
	ListActiveKeys(ctx context.Context, curve v1.Curve, algo v1.Algo, source string, minCount, limit int, pubkeys [][]byte) ([]pgstore.KeyTarget, error)
	FilterUnattemptedCells(ctx context.Context, pubkey []byte, source string, ps []outbox.Param) ([]outbox.Param, error)
	CreateExperiment(ctx context.Context, name string, spec []byte) (string, error)
	EnqueueExperimentJob(ctx context.Context, experimentID string, pubkey []byte, keyID int64, curve v1.Curve, algo v1.Algo, source string, params []outbox.Param) (string, []byte, error)
	EnqueueExperimentWindowJobs(ctx context.Context, experimentID string, pubkey []byte, keyID int64, curve v1.Curve, algo v1.Algo, source string, cells []outbox.Param, count int64, plan pgstore.WindowPlan, dryRun bool) (payloads [][]byte, jobs, windows int, err error)
}

type Publisher interface {
	PublishBatch(ctx context.Context, bodies [][]byte) error
}

type Options struct {
	Name       string
	Limit      int
	Pubkeys    [][]byte
	Rate       int
	DryRun     bool
	SpecJSON   []byte
	WindowMode window.Mode
	Stride     int
}

type Result struct {
	Name              string
	ExperimentID      string
	Cells             int
	Skips             []Skip
	KeysMatched       int
	JobsEnqueued      int
	CellsDispatched   int
	CellsDeduped      int
	KeysExhausted     int
	WindowsDispatched int
	DryRun            bool
}

func Run(ctx context.Context, store dispatchStore, pub Publisher, cfg *params.Config, spec Spec, opts Options) (Result, error) {
	if err := spec.Validate(); err != nil {
		return Result{}, err
	}
	mode := opts.WindowMode
	if mode == "" {
		mode = window.None
	}
	if err := window.ValidateTraversal(mode, opts.Stride); err != nil {
		return Result{}, fmt.Errorf("experiment: %w", err)
	}
	windowed := mode != window.None
	rc, err := cfg.Resolve(int16(spec.Curve), int16(spec.Algo))
	if err != nil {
		return Result{}, fmt.Errorf("resolve curve: %w", err)
	}

	var sourceNormalized bool
	if spec.Source == PooledSource {
		if isEnd(spec.Position) {
			return Result{}, fmt.Errorf("end-position (prefix/suffix) experiments require a registered per-source --source, not %s (pooled orientation is per-key); use --position offset or name a source", PooledSource)
		}
	} else if sourceNormalized, err = store.SourceNormalized(ctx, spec.Source); err != nil {
		return Result{}, err
	}

	cells, skips, err := Expand(spec, rc, sourceNormalized)
	if err != nil {
		return Result{}, err
	}
	minCount := cells[0].SignatureCount
	for _, c := range cells {
		if c.SignatureCount < minCount {
			minCount = c.SignatureCount
		}
	}

	res := Result{Name: opts.Name, Cells: len(cells), Skips: skips, DryRun: opts.DryRun}
	if res.Name == "" {
		res.Name = fmt.Sprintf("exp-%s-%s", spec.Position, uuid.NewString()[:8])
	}

	keys, err := store.ListActiveKeys(ctx, spec.Curve, spec.Algo, spec.Source, minCount, opts.Limit, opts.Pubkeys)
	if err != nil {
		return Result{}, err
	}
	res.KeysMatched = len(keys)
	if len(keys) == 0 {
		return res, nil
	}

	if !opts.DryRun {
		if res.ExperimentID, err = store.CreateExperiment(ctx, res.Name, opts.SpecJSON); err != nil {
			return Result{}, err
		}
	}

	for _, kt := range keys {
		feasible := make([]outbox.Param, 0, len(cells))
		for _, c := range cells {
			if int64(c.SignatureCount) <= kt.SignatureCount {
				feasible = append(feasible, c)
			}
		}
		survivors := feasible
		if !windowed {
			survivors, err = store.FilterUnattemptedCells(ctx, kt.Pubkey, spec.Source, feasible)
			if err != nil {
				return Result{}, err
			}
			res.CellsDeduped += len(feasible) - len(survivors)
		}
		if len(survivors) == 0 {
			res.KeysExhausted++
			continue
		}
		if windowed {
			plan := pgstore.WindowPlan{Mode: mode, Stride: opts.Stride}
			payloads, njobs, nwin, err := store.EnqueueExperimentWindowJobs(ctx, res.ExperimentID, kt.Pubkey, kt.KeyID, spec.Curve, spec.Algo, spec.Source, survivors, kt.SignatureCount, plan, opts.DryRun)
			if err != nil {
				return Result{}, err
			}
			if !opts.DryRun && len(payloads) > 0 {
				if err := pub.PublishBatch(ctx, payloads); err != nil {
					return Result{}, fmt.Errorf("publish experiment window jobs (pubkey=%x): %w", kt.Pubkey, err)
				}
			}
			res.JobsEnqueued += njobs
			res.WindowsDispatched += nwin
		} else {
			if !opts.DryRun {
				_, payload, err := store.EnqueueExperimentJob(ctx, res.ExperimentID, kt.Pubkey, kt.KeyID, spec.Curve, spec.Algo, spec.Source, survivors)
				if err != nil {
					return Result{}, err
				}
				if err := pub.PublishBatch(ctx, [][]byte{payload}); err != nil {
					return Result{}, fmt.Errorf("publish experiment job (pubkey=%x): %w", kt.Pubkey, err)
				}
			}
			res.JobsEnqueued++
		}
		res.CellsDispatched += len(survivors)
		if opts.Rate > 0 && !opts.DryRun {
			time.Sleep(time.Second / time.Duration(opts.Rate))
		}
	}
	return res, nil
}
