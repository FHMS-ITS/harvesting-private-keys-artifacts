package main

import (
	"github.com/spf13/cobra"

	pgmig "bn/internal/migrations/pg"
)

func migrateCmd() *cobra.Command {
	var pgURL string
	cmd := &cobra.Command{
		Use:   "migrate",
		Short: "Apply or roll back embedded PostgreSQL migrations (goose)",
	}
	cmd.PersistentFlags().StringVar(&pgURL, "pg-url", "",
		"PostgreSQL connection URL (or set BN_PG_URL)")

	resolve := func() (string, error) {
		return requireConn(pgURL, "BN_PG_URL", "--pg-url")
	}

	cmd.AddCommand(
		&cobra.Command{
			Use:   "up",
			Short: "Apply all pending migrations",
			RunE: func(cmd *cobra.Command, _ []string) error {
				url, err := resolve()
				if err != nil {
					return err
				}
				return pgmig.Up(cmd.Context(), url)
			},
		},
		&cobra.Command{
			Use:   "down",
			Short: "Roll back the most recent migration",
			RunE: func(cmd *cobra.Command, _ []string) error {
				url, err := resolve()
				if err != nil {
					return err
				}
				return pgmig.Down(cmd.Context(), url)
			},
		},
		&cobra.Command{
			Use:   "status",
			Short: "Print applied vs. pending migrations",
			RunE: func(cmd *cobra.Command, _ []string) error {
				url, err := resolve()
				if err != nil {
					return err
				}
				return pgmig.Status(cmd.Context(), url)
			},
		},
	)
	return cmd
}
