package experiment

import (
	"context"
	"fmt"

	"bn/internal/outbox"
	"bn/internal/pgstore"
)

type CellAttemptProbe interface {
	AttemptedMask(ctx context.Context, pubkey []byte, source string, ps []outbox.Param) ([]bool, error)
}

type Deduper struct {
	Ledger CellAttemptProbe
}

func (d Deduper) FilterUnattemptedCells(ctx context.Context, pubkey []byte, source string, ps []outbox.Param) ([]outbox.Param, error) {
	mask, err := d.Ledger.AttemptedMask(ctx, pubkey, source, ps)
	if err != nil {
		return nil, fmt.Errorf("ledger dedup probe: %w", err)
	}
	out := make([]outbox.Param, 0, len(ps))
	for i, p := range ps {
		if i < len(mask) && mask[i] {
			continue
		}
		out = append(out, p)
	}
	return out, nil
}

type ReconciledStore struct {
	*pgstore.Store
	Deduper
}
