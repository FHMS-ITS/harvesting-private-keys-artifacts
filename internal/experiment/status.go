package experiment

import (
	"context"
	"fmt"
	"sort"

	"github.com/google/uuid"

	"bn/internal/chstore"
	"bn/internal/pgstore"
)

type PGStatusReader interface {
	ExperimentStatusByName(ctx context.Context, name string) (pgstore.ExperimentStatus, error)
	ExperimentJobIDs(ctx context.Context, experimentID string) ([]uuid.UUID, error)
}

type LedgerStatusReader interface {
	CellTallyByJobs(ctx context.Context, jobIDs []uuid.UUID) ([]chstore.CellTally, error)
	ResultedJobIDs(ctx context.Context, jobIDs []uuid.UUID) ([]uuid.UUID, error)
}

func ReconcileStatus(ctx context.Context, pg PGStatusReader, ch LedgerStatusReader, name string) (pgstore.ExperimentStatus, error) {
	st, err := pg.ExperimentStatusByName(ctx, name)
	if err != nil {
		return pgstore.ExperimentStatus{}, err
	}
	jobIDs, err := pg.ExperimentJobIDs(ctx, st.ID)
	if err != nil {
		return pgstore.ExperimentStatus{}, err
	}
	cells, err := ch.CellTallyByJobs(ctx, jobIDs)
	if err != nil {
		return pgstore.ExperimentStatus{}, fmt.Errorf("reconcile experiment %q ledger cells: %w", name, err)
	}
	st.Cells = tallyByOutcome(cells)

	resulted, err := ch.ResultedJobIDs(ctx, jobIDs)
	if err != nil {
		return pgstore.ExperimentStatus{}, fmt.Errorf("reconcile experiment %q resulted: %w", name, err)
	}
	seen := make(map[uuid.UUID]struct{}, len(resulted))
	for _, id := range resulted {
		seen[id] = struct{}{}
	}
	st.Pending = st.Jobs - len(seen)
	return st, nil
}

type cellTallyKey struct {
	biasType       int16
	biasPosition   int16
	biasSize       int
	signatureCount int
}

func tallyByOutcome(cells []chstore.CellTally) []pgstore.CellStatus {
	tally := make(map[cellTallyKey]*pgstore.CellStatus)
	get := func(k cellTallyKey) *pgstore.CellStatus {
		c, ok := tally[k]
		if !ok {
			c = &pgstore.CellStatus{
				BiasType: k.biasType, BiasPosition: k.biasPosition,
				BiasSize: k.biasSize, SignatureCount: k.signatureCount,
			}
			tally[k] = c
		}
		return c
	}
	for _, cell := range cells {
		k := cellTallyKey{cell.BiasType, cell.BiasPosition, cell.BiasSize, cell.SignatureCount}
		switch cell.Outcome {
		case 1:
			get(k).Success++
		case 2:
			get(k).Failure++
		case 3:
			get(k).Error++
		}
	}

	out := make([]pgstore.CellStatus, 0, len(tally))
	for _, c := range tally {
		out = append(out, *c)
	}
	sort.Slice(out, func(i, j int) bool {
		a, b := out[i], out[j]
		switch {
		case a.BiasType != b.BiasType:
			return a.BiasType < b.BiasType
		case a.BiasPosition != b.BiasPosition:
			return a.BiasPosition < b.BiasPosition
		case a.BiasSize != b.BiasSize:
			return a.BiasSize < b.BiasSize
		default:
			return a.SignatureCount < b.SignatureCount
		}
	})
	return out
}
