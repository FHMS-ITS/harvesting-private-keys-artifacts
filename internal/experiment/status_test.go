package experiment

import (
	"context"
	"testing"

	"github.com/google/uuid"

	"bn/internal/chstore"
	"bn/internal/pgstore"
)

func tally(pk string, bt, bp int16, bs, sc int, outcome int16) chstore.CellTally {
	return chstore.CellTally{Pubkey: []byte(pk), BiasType: bt, BiasPosition: bp, BiasSize: bs, SignatureCount: sc, Outcome: outcome}
}

func find(cells []pgstore.CellStatus, bt, bp int16, bs, sc int) pgstore.CellStatus {
	for _, c := range cells {
		if c.BiasType == bt && c.BiasPosition == bp && c.BiasSize == bs && c.SignatureCount == sc {
			return c
		}
	}
	return pgstore.CellStatus{}
}

func TestTallyByOutcomeCountsByOutcome(t *testing.T) {
	cells := tallyByOutcome([]chstore.CellTally{
		tally("pkA", 1, 1, 8, 10, 1),
		tally("pkB", 1, 1, 8, 10, 2),
		tally("pkC", 2, 2, 6, 20, 3),
	})
	if c := find(cells, 1, 1, 8, 10); c.Success != 1 || c.Failure != 1 || c.Error != 0 {
		t.Errorf("cell (1,1,8,10) = %+v, want success=1 failure=1", c)
	}
	if c := find(cells, 2, 2, 6, 20); c.Error != 1 {
		t.Errorf("cell (2,2,6,20) error = %d, want 1", c.Error)
	}
}

func TestTallyByOutcomeSuccessCellCountedOnce(t *testing.T) {
	cells := tallyByOutcome([]chstore.CellTally{tally("pkA", 1, 1, 8, 10, 1)})
	if len(cells) != 1 {
		t.Fatalf("want 1 cell, got %d: %+v", len(cells), cells)
	}
	if c := cells[0]; c.Success != 1 || c.Failure != 0 || c.Error != 0 {
		t.Errorf("cell = %+v, want success=1 failure=0", c)
	}
}

func TestTallyByOutcomeSorted(t *testing.T) {
	cells := tallyByOutcome([]chstore.CellTally{
		tally("p", 2, 2, 6, 20, 2),
		tally("p", 1, 1, 8, 10, 2),
		tally("p", 1, 1, 4, 10, 2),
	})
	if len(cells) != 3 {
		t.Fatalf("want 3 cells, got %d", len(cells))
	}
	if cells[0].BiasType != 1 || cells[0].BiasSize != 4 {
		t.Errorf("first cell = %+v, want (1,1,4,10)", cells[0])
	}
	if cells[2].BiasType != 2 {
		t.Errorf("last cell = %+v, want the type-2 cell", cells[2])
	}
}

type fakePGStatus struct {
	status pgstore.ExperimentStatus
	jobIDs []uuid.UUID
}

func (f *fakePGStatus) ExperimentStatusByName(context.Context, string) (pgstore.ExperimentStatus, error) {
	return f.status, nil
}
func (f *fakePGStatus) ExperimentJobIDs(context.Context, string) ([]uuid.UUID, error) {
	return f.jobIDs, nil
}

type fakeCHStatus struct {
	resulted []uuid.UUID
}

func (f *fakeCHStatus) CellTallyByJobs(context.Context, []uuid.UUID) ([]chstore.CellTally, error) {
	return nil, nil
}
func (f *fakeCHStatus) ResultedJobIDs(context.Context, []uuid.UUID) ([]uuid.UUID, error) {
	return f.resulted, nil
}

func TestReconcileStatusLedgerPending(t *testing.T) {
	j1, j2, j3, j4 := uuid.New(), uuid.New(), uuid.New(), uuid.New()
	pg := &fakePGStatus{
		status: pgstore.ExperimentStatus{ID: "exp-1", Name: "c", Jobs: 4},
		jobIDs: []uuid.UUID{j1, j2, j3, j4},
	}
	ch := &fakeCHStatus{resulted: []uuid.UUID{j1, j2, j1}}
	st, err := ReconcileStatus(context.Background(), pg, ch, "c")
	if err != nil {
		t.Fatalf("ReconcileStatus: %v", err)
	}
	if st.Pending != 2 {
		t.Fatalf("Pending = %d, want 2 (4 jobs minus the 2 distinct resulted)", st.Pending)
	}
}

func TestReconcileStatusPendingZeroWhenAllResulted(t *testing.T) {
	j1, j2 := uuid.New(), uuid.New()
	pg := &fakePGStatus{
		status: pgstore.ExperimentStatus{ID: "exp-2", Name: "d", Jobs: 2},
		jobIDs: []uuid.UUID{j1, j2},
	}
	ch := &fakeCHStatus{resulted: []uuid.UUID{j1, j2}}
	st, err := ReconcileStatus(context.Background(), pg, ch, "d")
	if err != nil {
		t.Fatalf("ReconcileStatus: %v", err)
	}
	if st.Pending != 0 {
		t.Fatalf("Pending = %d, want 0 (both jobs resulted)", st.Pending)
	}
}
