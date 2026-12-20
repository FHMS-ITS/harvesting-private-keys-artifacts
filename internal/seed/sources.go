package seed

import (
	"context"
	"encoding/json"
	"fmt"

	"github.com/jackc/pgx/v5/pgxpool"

	"bn/internal/pgstore"
)

type SourcesResult struct {
	Inserted int
	Existed  int
}

type sourceInput struct {
	Name        string `json:"name"`
	Normalized  *bool  `json:"normalized"`
	Description string `json:"description"`
}

func LoadSources(ctx context.Context, pool *pgxpool.Pool, data []byte) (SourcesResult, error) {
	var inputs []sourceInput
	if err := json.Unmarshal(data, &inputs); err != nil {
		return SourcesResult{}, fmt.Errorf("parse sources JSON: %w", err)
	}

	store := pgstore.New(pool)
	var res SourcesResult
	for i, in := range inputs {
		if in.Name == "" {
			return SourcesResult{}, fmt.Errorf("source %d: name is required", i)
		}
		if in.Normalized == nil {
			return SourcesResult{}, fmt.Errorf("source %d (%q): normalized is required", i, in.Name)
		}
		r, err := store.RegisterSource(ctx, in.Name, *in.Normalized, in.Description)
		if err != nil {
			return SourcesResult{}, fmt.Errorf("source %d (%q): %w", i, in.Name, err)
		}
		if r.Inserted {
			res.Inserted++
		}
		if r.Existed {
			res.Existed++
		}
	}
	return res, nil
}
