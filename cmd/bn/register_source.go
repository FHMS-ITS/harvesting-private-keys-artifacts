package main

import (
	"fmt"

	"github.com/spf13/cobra"

	"bn/internal/pgstore"
)

func registerSourceCmd() *cobra.Command {
	var name, description, pgURL string
	var normalized, notNormalized bool
	cmd := &cobra.Command{
		Use:   "register-source",
		Short: "Register an extractor source in bn.sources",
		RunE: func(cmd *cobra.Command, _ []string) error {
			if name == "" {
				return fmt.Errorf("--name is required")
			}
			if normalized == notNormalized {
				return fmt.Errorf("exactly one of --normalized or --no-normalized is required")
			}
			url, err := requireConn(pgURL, "BN_PG_URL", "--pg-url")
			if err != nil {
				return err
			}
			ctx := cmd.Context()
			pool, err := newPgPool(ctx, url)
			if err != nil {
				return fmt.Errorf("connect postgres: %w", err)
			}
			defer pool.Close()

			res, err := pgstore.New(pool).RegisterSource(ctx, name, normalized, description)
			if err != nil {
				return err
			}
			switch {
			case res.Inserted:
				cmd.Printf("register-source: inserted %q (normalized=%t)\n", name, normalized)
			case res.Existed:
				cmd.Printf("register-source: %q already registered with normalized=%t (no-op)\n", name, normalized)
			}
			return nil
		},
	}
	cmd.Flags().StringVar(&name, "name", "",
		"source name to register (required, e.g. bitcoin, ethereum, dnssec)")
	cmd.Flags().BoolVar(&normalized, "normalized", false,
		"the source applies the scheme's ±k convention (low_s ECDSA / even-Y Schnorr)")
	cmd.Flags().BoolVar(&notNormalized, "no-normalized", false,
		"the source submits raw / as-signed nonces (mutually exclusive with --normalized)")
	cmd.Flags().StringVar(&description, "description", "",
		"free-text description (optional)")
	cmd.Flags().StringVar(&pgURL, "pg-url", "",
		"PostgreSQL connection URL (or set BN_PG_URL)")
	return cmd
}
