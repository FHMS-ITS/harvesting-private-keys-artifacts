package main

import (
	"fmt"

	"github.com/spf13/cobra"

	"bn/internal/pgstore"
)

func detectReuseCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "detect-reuse",
		Short: "Global nonce-reuse: recovery status",
	}
	cmd.AddCommand(detectReuseStatusCmd())
	return cmd
}

func detectReuseStatusCmd() *cobra.Command {
	var pgURL string
	cmd := &cobra.Command{
		Use:   "status",
		Short: "Show the reuse ledger tallies and pending-recovery queue depth",
		RunE: func(cmd *cobra.Command, _ []string) error {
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
			info, err := pgstore.New(pool).ReuseStatus(ctx)
			if err != nil {
				return err
			}
			cmd.Printf("pending:    %d (collision points queued for recovery)\n", info.Pending)
			cmd.Printf("findings:   %d (intra-key %d, cross-key %d, mixed %d)\n",
				info.Findings, info.IntraKey, info.CrossKey, info.Mixed)
			cmd.Printf("recoveries: %d (keys exhibiting cross-key reuse)\n", info.Recoveries)
			return nil
		},
	}
	cmd.Flags().StringVar(&pgURL, "pg-url", "", "PostgreSQL connection URL (or set BN_PG_URL)")
	return cmd
}
