package main

import (
	"fmt"
	"log/slog"
	"os"
	"strings"

	"github.com/spf13/cobra"

	"bn/internal/pgpool"
	"bn/internal/pgstore"
	"bn/internal/smallbloom"
	"bn/internal/smallnonce"
	"bn/internal/smallnoncebackfill"
	"bn/internal/smallprivatekeybackfill"
	"bn/internal/telemetry"
)

func smallPrivatekeyCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "small-privatekey",
		Short: "Historical small-private-key detection over already-ingested pubkeys",
	}
	cmd.AddCommand(smallPrivatekeyBackfillCmd())
	return cmd
}

func smallPrivatekeyBackfillCmd() *cobra.Command {
	var pgURL, bloomDir string
	var maxBits, concurrency int
	var fp, highFactor float64
	cmd := &cobra.Command{
		Use:   "backfill",
		Short: "Scan stored pubkeys for small private keys and record the breaks",
		RunE: func(cmd *cobra.Command, _ []string) error {
			url, err := requireConn(pgURL, "BN_PG_URL", "--pg-url")
			if err != nil {
				return err
			}
			log := telemetry.NewLogger(slog.LevelInfo)

			if bloomDir == "" {
				bloomDir = os.Getenv("BN_SMALL_NONCE_BLOOM_DIR")
			}
			if bloomDir == "" {
				bloomDir = defaultSmallNonceBloomDir
			}
			filters, closeFilters, err := openSmallNonceFilters(bloomDir, maxBits, fp, log)
			if err != nil {
				return err
			}
			defer closeFilters()

			ctx := cmd.Context()
			pool, err := pgpool.NewWithMaxConns(ctx, url, int32(2*concurrency+2))
			if err != nil {
				return fmt.Errorf("connect postgres: %w", err)
			}
			defer pool.Close()
			store := pgstore.New(pool)
			store.UseSmallPrivatekey(smallnonce.PubkeyProbeKeyFunc(), smallnonce.SmallPrivatekeyRecoverFunc())

			names := map[int16]string{}
			for _, sc := range smallbloom.SupportedCurves() {
				names[sc.Curve] = sc.Name
			}
			nameFn := func(c int16) string {
				if n, ok := names[c]; ok {
					return n
				}
				return fmt.Sprintf("curve-%d", c)
			}

			runner := smallprivatekeybackfill.NewRunner(store, filters, smallprivatekeybackfill.Config{
				Concurrency: concurrency,
				FP:          fp,
				HighFactor:  highFactor,
				ProbeKey:    smallnonce.PubkeyProbeKeyFunc(),
				Log: func(shard int, lo, hi int64, scanned, hits, breaks uint64) {
					log.Info("pubkey shard scanned", "shard", shard, "lo_block", lo, "hi_block", hi,
						"scanned", scanned, "hits", hits, "breaks", breaks)
				},
			})

			log.Info("small-privatekey backfill starting", "curves", len(filters.Curves()), "concurrency", concurrency)
			sum, err := runner.Run(ctx)
			if err != nil {
				return err
			}
			var out strings.Builder
			out.WriteString(smallnoncebackfill.FormatSummary(sum.Curves, fp, nameFn))
			fmt.Fprintf(&out, "malformed=%d orphans=%d (both expected 0; investigate any non-zero before trusting the count)\n",
				sum.Malformed, sum.Orphans)
			log.Info("small-privatekey backfill complete", "malformed", sum.Malformed, "orphans", sum.Orphans)
			cmd.Print(out.String())
			return nil
		},
	}
	cmd.Flags().StringVar(&pgURL, "pg-url", "", "PostgreSQL connection URL (or set BN_PG_URL)")
	cmd.Flags().StringVar(&bloomDir, "dir", "",
		"directory holding the <curve>.bloom files (default "+defaultSmallNonceBloomDir+"; or BN_SMALL_NONCE_BLOOM_DIR)")
	cmd.Flags().IntVar(&maxBits, "max-bits", 32, "small-key bound min(d, order-d) < 2^N; MUST match the built filters")
	cmd.Flags().Float64Var(&fp, "fp", 1e-6, "configured Bloom false-positive rate; MUST match the built filters")
	cmd.Flags().IntVar(&concurrency, "concurrency", 4,
		"ctid-range shard workers (start ~4-6 on an HDD/ZFS pool shared with live ingest; raise only on a "+
			"dedicated SSD/NVMe tier — too high seek-thrashes the disks and starves live ingest)")
	cmd.Flags().Float64Var(&highFactor, "fp-high-factor", 4.0,
		"flag a curve in the summary whose observed FP rate exceeds this multiple of --fp")
	return cmd
}
