package main

import (
	"github.com/spf13/cobra"

	chmig "bn/internal/migrations/ch"
)

func migrateCHCmd() *cobra.Command {
	var chURL string
	cmd := &cobra.Command{
		Use:   "migrate-ch",
		Short: "Apply or roll back embedded ClickHouse migrations",
	}
	cmd.PersistentFlags().StringVar(&chURL, "ch-url", "",
		"ClickHouse connection URL (or set BN_CH_URL)")

	resolve := func() (string, error) {
		return requireConn(chURL, "BN_CH_URL", "--ch-url")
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
				return chmig.Up(cmd.Context(), url)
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
				return chmig.Down(cmd.Context(), url)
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
				return chmig.Status(cmd.Context(), url)
			},
		},
	)
	return cmd
}
