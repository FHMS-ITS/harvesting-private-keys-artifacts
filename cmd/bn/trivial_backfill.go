package main

import (
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/spf13/cobra"

	"bn/internal/pgpool"
	"bn/internal/pgstore"
	"bn/internal/smallnonce"
	"bn/internal/telemetry"
	"bn/internal/trivialbackfill"
)

func trivialBackfillCmd() *cobra.Command {
	var pgURL, stateDir, smallNonceDir string
	var concurrency, pubkeyConcurrency, pubkeyReadConcurrency, smallNonceMaxBits int
	var fp, headroom, smallNonceFP float64
	var expectedKeys int64
	var includeSmallNonce, includeKEqualsH bool
	cmd := &cobra.Command{
		Use:   "backfill-trivial",
		Short: "Scan stored signatures for k==d/qx/qy over all keys and record the breaks",
		RunE: func(cmd *cobra.Command, _ []string) error {
			url, err := requireConn(pgURL, "BN_PG_URL", "--pg-url")
			if err != nil {
				return err
			}
			log := telemetry.NewLogger(slog.LevelInfo)
			ctx := cmd.Context()

			maxConns := 2*concurrency + 2
			if pubkeyReadConcurrency > maxConns {
				maxConns = pubkeyReadConcurrency
			}
			pool, err := pgpool.NewWithMaxConns(ctx, url, int32(maxConns))
			if err != nil {
				return fmt.Errorf("connect postgres: %w", err)
			}
			defer pool.Close()
			store := pgstore.New(pool)

			var smallFilters trivialbackfill.SmallNonceFilters
			if includeSmallNonce {
				if smallNonceDir == "" {
					smallNonceDir = os.Getenv("BN_SMALL_NONCE_BLOOM_DIR")
				}
				if smallNonceDir == "" {
					smallNonceDir = defaultSmallNonceBloomDir
				}
				filters, closeFilters, ferr := openSmallNonceFilters(smallNonceDir, smallNonceMaxBits, smallNonceFP, log)
				if ferr != nil {
					return ferr
				}
				defer closeFilters()
				store.UseSmallNonceRecovery(smallnonce.RecoverFunc())
				smallFilters = filters
			}

			cfg := trivialbackfill.Config{
				ScanConcurrency:  concurrency,
				BuildConcurrency: pubkeyConcurrency,
				ReadConcurrency:  pubkeyReadConcurrency,
				FP:               fp,
				ExpectedKeys:     expectedKeys,
				SizingHeadroom:   headroom,
				SmallNonce:       smallFilters,
				IncludeKEqualsH:  includeKEqualsH,
				Log: func(p string, rows, hits, breaks uint64) {
					log.Info("partition scanned", "partition", p, "rows", rows, "hits", hits, "breaks", breaks)
				},
				BuildLog: func(computeWorkers int, targets uint64, m, k uint) {
					log.Info("target bloom built", "compute_workers", computeWorkers, "targets", targets, "bits", m, "hashes", k)
				},
			}
			if stateDir != "" {
				if err := os.MkdirAll(stateDir, 0o755); err != nil {
					return fmt.Errorf("create backfill state dir %s: %w", stateDir, err)
				}
				cfg.PartitionDone = func(p string) (bool, error) {
					_, serr := os.Stat(filepath.Join(stateDir, p+".done"))
					if serr == nil {
						return true, nil
					}
					if os.IsNotExist(serr) {
						return false, nil
					}
					return false, serr
				}
				cfg.MarkDone = func(p string) error {
					return os.WriteFile(filepath.Join(stateDir, p+".done"), []byte("done\n"), 0o644)
				}
			}

			runner := trivialbackfill.NewRunner(store, cfg)
			log.Info("trivial backfill starting",
				"scan_concurrency", concurrency, "build_concurrency", pubkeyConcurrency,
				"read_concurrency", pubkeyReadConcurrency, "fp", fp, "state_dir", stateDir)
			sum, err := runner.Run(ctx)
			if err != nil {
				return err
			}
			log.Info("trivial backfill complete")
			cmd.Print(formatTrivialSummary(sum))
			return nil
		},
	}
	cmd.Flags().StringVar(&pgURL, "pg-url", "", "PostgreSQL connection URL (or set BN_PG_URL)")
	cmd.Flags().StringVar(&stateDir, "state-dir", "",
		"directory for per-partition resume markers (empty ⇒ a non-resumable run)")
	cmd.Flags().IntVar(&concurrency, "concurrency", 4,
		"Phase-2 partition scan workers (start ~4-6 on an HDD/ZFS pool; too high seek-thrashes the disks)")
	cmd.Flags().IntVar(&pubkeyConcurrency, "pubkey-concurrency", runtime.NumCPU(),
		"Phase-1 CPU compute workers for the target-Bloom build (the base-mults; default #cores). "+
			"Connection-free — a single writer owns the one shared Bloom, so this scales with cores, not DB conns")
	cmd.Flags().IntVar(&pubkeyReadConcurrency, "pubkey-read-concurrency", 4,
		"Phase-1 reader DB connections feeding the compute pool (a handful; the read is cheap and paced by compute)")
	cmd.Flags().Float64Var(&fp, "fp", 1e-6, "target Bloom false-positive rate")
	cmd.Flags().Float64Var(&headroom, "sizing-headroom", 0,
		"target Bloom over-provision factor over the estimated key count (0 ⇒ default 1.5)")
	cmd.Flags().Int64Var(&expectedKeys, "expected-keys", 0,
		"override the bn.pubkeys count used to size the Bloom (0 ⇒ reltuples estimate, then key_id range width)")
	cmd.Flags().BoolVar(&includeSmallNonce, "include-small-nonce", false,
		"also probe the resident small-nonce filters in the SAME scan and record class-5 breaks — "+
			"one pass instead of a separate small-nonce backfill. Requires the filters built")
	cmd.Flags().StringVar(&smallNonceDir, "small-nonce-dir", "",
		"directory holding the <curve>.bloom files for --include-small-nonce (default "+defaultSmallNonceBloomDir+"; or BN_SMALL_NONCE_BLOOM_DIR)")
	cmd.Flags().IntVar(&smallNonceMaxBits, "small-nonce-max-bits", 32,
		"small-nonce bound k < 2^N for --include-small-nonce; MUST match the built filters")
	cmd.Flags().Float64Var(&smallNonceFP, "small-nonce-fp", 1e-6,
		"configured small-nonce Bloom false-positive rate for --include-small-nonce; MUST match the built filters")
	cmd.Flags().BoolVar(&includeKEqualsH, "include-k-equals-h", false,
		"also run the per-signature k==h check (nonce == message digest) in the same scan (ECDSA/Schnorr; "+
			"EdDSA is un-backfillable). EXPENSIVE: a base-multiply on every row, fanned to the --pubkey-concurrency CPU pool")
	return cmd
}

func formatTrivialSummary(s trivialbackfill.Summary) string {
	type row struct {
		class pgstore.BreakClass
		name  string
	}
	classes := []row{
		{pgstore.ClassKEqualD, "k_eq_d"},
		{pgstore.ClassKEqualQx, "k_eq_qx"},
		{pgstore.ClassKEqualQy, "k_eq_qy"},
	}
	if s.ByClass[pgstore.ClassKEqualH] > 0 {
		classes = append(classes, row{pgstore.ClassKEqualH, "k_eq_h"})
	}
	if s.ByClass[pgstore.ClassSmallNonce] > 0 {
		classes = append(classes, row{pgstore.ClassSmallNonce, "small_nonce"})
	}
	var b strings.Builder
	fmt.Fprintf(&b, "trivial backfill summary:\n")
	fmt.Fprintf(&b, "  targets loaded : %d (bloom fp %.0e)\n", s.Targets, s.FP)
	fmt.Fprintf(&b, "  rows scanned   : %d\n", s.Rows)
	fmt.Fprintf(&b, "  bloom hits     : %d\n", s.Hits)
	fmt.Fprintf(&b, "  resolved       : %d\n", s.Resolved)
	fmt.Fprintf(&b, "  breaks (flips) : %d\n", s.Breaks)
	for _, c := range classes {
		fmt.Fprintf(&b, "  class %-11s: %d\n", c.name, s.ByClass[c.class])
	}
	return b.String()
}
