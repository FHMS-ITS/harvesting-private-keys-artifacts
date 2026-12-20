package main

import (
	"fmt"

	"github.com/spf13/cobra"

	"bn/internal/pgstore"
)

func backfillDispatchCursorCmd() *cobra.Command {
	var pgURL string
	var batch int64
	cmd := &cobra.Command{
		Use:   "backfill-dispatch-cursor",
		Short: "Reconcile bn.keys.dispatched_through_seq to the ordinal watermark (dispatch cutover; run once, pipeline paused, before deploying schedule-dispatch)",
		RunE: func(cmd *cobra.Command, _ []string) error {
			url, err := requireConn(pgURL, "BN_PG_URL", "--pg-url")
			if err != nil {
				return err
			}
			if batch <= 0 {
				return fmt.Errorf("--batch must be > 0, got %d", batch)
			}
			ctx := cmd.Context()
			pool, err := newPgPool(ctx, url)
			if err != nil {
				return fmt.Errorf("connect postgres: %w", err)
			}
			defer pool.Close()
			s := pgstore.New(pool)

			var maxKeyID int64
			if err := pool.QueryRow(ctx, "SELECT COALESCE(max(key_id), 0) FROM bn.pubkeys").Scan(&maxKeyID); err != nil {
				return fmt.Errorf("read max key_id: %w", err)
			}
			var total int64
			for lo := int64(1); lo <= maxKeyID; lo += batch {
				n, err := s.BackfillDispatchCursor(ctx, lo, lo+batch)
				if err != nil {
					return err
				}
				total += n
				cmd.Printf("backfill-dispatch-cursor: key_id [%d,%d) reconciled %d axes (running total %d)\n", lo, lo+batch, n, total)
			}
			cmd.Printf("backfill-dispatch-cursor: done, %d axes reconciled through key_id %d\n", total, maxKeyID)
			return nil
		},
	}
	cmd.Flags().StringVar(&pgURL, "pg-url", "", "PostgreSQL connection URL (or set BN_PG_URL)")
	cmd.Flags().Int64Var(&batch, "batch", 50000, "key_id range size per reconcile query (bounds per-query memory)")
	return cmd
}
