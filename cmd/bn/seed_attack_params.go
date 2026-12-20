package main

import (
	"fmt"

	"github.com/spf13/cobra"

	"bn/internal/seed"
)

func seedAttackParamsCmd() *cobra.Command {
	var fromPath, pgURL string
	var noCollapse bool
	cmd := &cobra.Command{
		Use:   "seed-attack-params",
		Short: "Import tuned attack_params JSON into PG (immutable-row upsert)",
		RunE: func(cmd *cobra.Command, _ []string) error {
			if fromPath == "" {
				return fmt.Errorf("--from is required")
			}
			url, err := requireConn(pgURL, "BN_PG_URL", "--pg-url")
			if err != nil {
				return err
			}
			data, err := seed.ReadParamsInput(fromPath)
			if err != nil {
				return fmt.Errorf("read %s: %w", fromPath, err)
			}

			ctx := cmd.Context()
			pool, err := newPgPool(ctx, url)
			if err != nil {
				return fmt.Errorf("connect postgres: %w", err)
			}
			defer pool.Close()

			res, err := seed.LoadAttackParams(ctx, pool, data, !noCollapse)
			if err != nil {
				return err
			}
			cmd.Printf("seed-attack-params: %d inserted, %d updated, %d unchanged (from %s)\n",
				res.Inserted, res.Updated, res.Unchanged, fromPath)
			return nil
		},
	}
	cmd.Flags().StringVar(&fromPath, "from", "",
		"path to tuned attack-params JSONL — a file, or a directory whose *.jsonl are concatenated (required)")
	cmd.Flags().StringVar(&pgURL, "pg-url", "", "PostgreSQL connection URL (or set BN_PG_URL)")
	cmd.Flags().BoolVar(&noCollapse, "no-collapse", false,
		"keep every (bias_size, signature_count) input row instead of collapsing each plateau to the breakover frontier. Tuned mode reads the frontier, so the default (collapse) is what you want; --no-collapse is a legacy escape hatch (the dense-grid producer is retired)")
	return cmd
}
