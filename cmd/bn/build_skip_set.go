package main

import (
	"fmt"
	"log/slog"
	"os/signal"
	"syscall"

	"github.com/spf13/cobra"

	"bn/internal/backfill"
	"bn/internal/telemetry"
)

func buildSkipSetCmd() *cobra.Command {
	var from []string
	var curveName, out string
	cmd := &cobra.Command{
		Use:   "build-skip-set",
		Short: "Build the exact skip-set of already-ingested signature identities",
		Long: `Stream the already-backfilled corpus msgpack file(s) and write the exact set
of signature identities the full-chain extractor skips, so a 0→tip re-scan does
not re-pay a per-bundle ingest dedup no-op on signatures already stored.

--from is one or more msgpack files (comma-separated or repeated); pass ALL of a
source's backfilled files so the set covers the whole corpus (any uncovered
signature is only a harmless extra no-op, never a dropped signature). --curve is
taken from the flag OR a recognized token in the first --from filename (strict,
fail-loud, same as 'bn backfill'). --out is the set-file path — put it on an SSD
tier, never the HDD pool.

Malformed legacy records are counted and skipped (they were never ingested);
a structurally corrupt msgpack stream aborts. A non-empty corpus that yields
zero valid signatures fails loud rather than writing a filter-nothing set.`,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if len(from) == 0 {
				return fmt.Errorf("--from is required (one or more corpus msgpack files)")
			}
			if out == "" {
				return fmt.Errorf("--out is required")
			}
			curve, err := resolveCurve(curveName, from[0])
			if err != nil {
				return err
			}
			log := telemetry.NewLogger(slog.LevelInfo)
			ctx, stop := signal.NotifyContext(cmd.Context(), syscall.SIGINT, syscall.SIGTERM)
			defer stop()
			sum, err := backfill.BuildSkipSet(ctx, backfill.SkipSetArgs{
				From:  from,
				Curve: curve,
				Out:   out,
			}, log)
			if err != nil {
				return err
			}
			log.Info("skip-set built",
				"out", sum.OutPath,
				"files", sum.FilesRead,
				"records", sum.Records,
				"signatures", sum.Signatures,
				"unique", sum.UniqueSignatures,
				"malformed_records", sum.MalformedRecords,
				"bytes", sum.OutBytes,
			)
			return nil
		},
	}
	cmd.Flags().StringSliceVar(&from, "from", nil,
		"corpus msgpack file(s) — comma-separated or repeated (required); pass ALL of the source's files")
	cmd.Flags().StringVar(&curveName, "curve", "",
		"curve (case-insensitive); inferred from a recognized token in the first --from filename if omitted")
	cmd.Flags().StringVar(&out, "out", "",
		"output set-file path (required); place on an SSD tier, never the HDD pool")
	return cmd
}
