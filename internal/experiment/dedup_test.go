package experiment

import (
	"context"
	"errors"
	"testing"

	"bn/internal/outbox"
)

type maskProbe struct {
	attempted map[[2]int]bool
	err       error
}

func (p maskProbe) AttemptedMask(_ context.Context, _ []byte, _ string, ps []outbox.Param) ([]bool, error) {
	if p.err != nil {
		return nil, p.err
	}
	mask := make([]bool, len(ps))
	for i, c := range ps {
		mask[i] = p.attempted[[2]int{c.BiasSize, c.SignatureCount}]
	}
	return mask, nil
}

func cell(biasSize, count int) outbox.Param {
	return outbox.Param{BiasType: 1, BiasPosition: 1, BiasSize: biasSize, SignatureCount: count}
}

func TestDeduperUsesLedger(t *testing.T) {
	d := Deduper{Ledger: maskProbe{attempted: map[[2]int]bool{{8, 10}: true, {9, 11}: true}}}
	ps := []outbox.Param{cell(8, 10), cell(9, 11), cell(10, 12)}
	got, err := d.FilterUnattemptedCells(context.Background(), []byte("pk"), "bitcoin", ps)
	if err != nil {
		t.Fatalf("FilterUnattemptedCells: %v", err)
	}
	if len(got) != 1 || got[0].BiasSize != 10 {
		t.Errorf("survivors = %+v, want only the fresh cell (10,12)", got)
	}
}

func TestDeduperPropagatesProbeError(t *testing.T) {
	boom := errors.New("boom")
	ps := []outbox.Param{cell(8, 10)}
	if _, err := (Deduper{Ledger: maskProbe{err: boom}}).
		FilterUnattemptedCells(context.Background(), []byte("pk"), "s", ps); err == nil {
		t.Error("want error when the ledger probe fails")
	}
}
