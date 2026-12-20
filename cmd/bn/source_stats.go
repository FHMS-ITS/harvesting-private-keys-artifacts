package main

import (
	"fmt"

	"github.com/spf13/cobra"

	"bn/internal/pgstore"
)

func sourceStatsCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "source-stats",
		Short: "Per-source volume rollup (bn.source_stats) for the lab-screen dashboard",
	}
	cmd.AddCommand(sourceStatsReconcileCmd())
	return cmd
}

func sourceStatsReconcileCmd() *cobra.Command {
	var pgURL string
	cmd := &cobra.Command{
		Use:   "reconcile",
		Short: "Rebuild bn.source_stats from bn.keys (one-time seed + drift repair; run with the ingest worker stopped)",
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

			stats, err := pgstore.New(pool).ReconcileSourceStats(ctx)
			if err != nil {
				return err
			}
			var totalSigs, totalKeys int64
			for _, st := range stats {
				cmd.Printf("%-14s %15d sigs  %12d keys\n", st.Source, st.Signatures, st.Keys)
				totalSigs += st.Signatures
				totalKeys += st.Keys
			}
			cmd.Printf("source-stats reconcile: %d sources, %d signatures, %d keys total\n",
				len(stats), totalSigs, totalKeys)
			return nil
		},
	}
	cmd.Flags().StringVar(&pgURL, "pg-url", "", "PostgreSQL connection URL (or set BN_PG_URL)")
	return cmd
}
