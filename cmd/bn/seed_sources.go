package main

import (
	"fmt"
	"os"

	"github.com/spf13/cobra"

	"bn/internal/seed"
)

func seedSourcesCmd() *cobra.Command {
	var fromPath, pgURL string
	cmd := &cobra.Command{
		Use:   "seed-sources",
		Short: "Register extractor sources from a JSON array into bn.sources (idempotent)",
		RunE: func(cmd *cobra.Command, _ []string) error {
			if fromPath == "" {
				return fmt.Errorf("--from is required")
			}
			url, err := requireConn(pgURL, "BN_PG_URL", "--pg-url")
			if err != nil {
				return err
			}
			data, err := os.ReadFile(fromPath)
			if err != nil {
				return fmt.Errorf("read %s: %w", fromPath, err)
			}

			ctx := cmd.Context()
			pool, err := newPgPool(ctx, url)
			if err != nil {
				return fmt.Errorf("connect postgres: %w", err)
			}
			defer pool.Close()

			res, err := seed.LoadSources(ctx, pool, data)
			if err != nil {
				return err
			}
			cmd.Printf("seed-sources: %d inserted, %d existing (from %s)\n",
				res.Inserted, res.Existed, fromPath)
			return nil
		},
	}
	cmd.Flags().StringVar(&fromPath, "from", "",
		"path to the sources JSON array [{name, normalized, description}, …] (required)")
	cmd.Flags().StringVar(&pgURL, "pg-url", "", "PostgreSQL connection URL (or set BN_PG_URL)")
	return cmd
}
