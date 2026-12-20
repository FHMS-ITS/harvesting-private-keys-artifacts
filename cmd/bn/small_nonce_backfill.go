package main

import (
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"

	"github.com/spf13/cobra"

	"bn/internal/pgpool"
	"bn/internal/pgstore"
	"bn/internal/smallbloom"
	"bn/internal/smallnonce"
	"bn/internal/smallnoncebackfill"
	"bn/internal/telemetry"
)

func smallNonceCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "small-nonce",
		Short: "Historical small-nonce detection over already-ingested signatures",
	}
	cmd.AddCommand(smallNonceBackfillCmd())
	return cmd
}

func smallNonceBackfillCmd() *cobra.Command {
	var pgURL, bloomDir, stateDir string
	var maxBits, concurrency int
	var fp, highFactor float64
	cmd := &cobra.Command{
		Use:   "backfill",
		Short: "Scan stored signatures for small nonces and record the breaks",
		RunE: func(cmd *cobra.Command, _ []string) error {
			url, err := requireConn(pgURL, "BN_PG_URL", "--pg-url")
			if err != nil {
				return err
			}
			if bloomDir == "" {
				bloomDir = os.Getenv("BN_SMALL_NONCE_BLOOM_DIR")
			}
			if bloomDir == "" {
				bloomDir = defaultSmallNonceBloomDir
			}
			if stateDir == "" {
				stateDir = filepath.Join(bloomDir, ".backfill-state")
			}
			if err := os.MkdirAll(stateDir, 0o755); err != nil {
				return fmt.Errorf("create backfill state dir %s: %w", stateDir, err)
			}
			log := telemetry.NewLogger(slog.LevelInfo)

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
			store.UseSmallNonceRecovery(smallnonce.RecoverFunc())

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

			runner := smallnoncebackfill.NewRunner(store, filters,
				smallnoncebackfill.Config{
					Concurrency: concurrency,
					FP:          fp,
					HighFactor:  highFactor,
					PartitionDone: func(p string) (bool, error) {
						_, serr := os.Stat(filepath.Join(stateDir, p+".done"))
						if serr == nil {
							return true, nil
						}
						if os.IsNotExist(serr) {
							return false, nil
						}
						return false, serr
					},
					MarkDone: func(p string) error {
						return os.WriteFile(filepath.Join(stateDir, p+".done"), []byte("done\n"), 0o644)
					},
					Log: func(p string, rows, hits, breaks uint64) {
						log.Info("partition scanned", "partition", p, "rows", rows, "hits", hits, "breaks", breaks)
					},
				})

			log.Info("small-nonce backfill starting", "curves", len(filters.curves), "concurrency", concurrency, "state_dir", stateDir)
			sums, err := runner.Run(ctx)
			if err != nil {
				return err
			}
			summary := smallnoncebackfill.FormatSummary(sums, fp, nameFn)
			log.Info("small-nonce backfill complete")
			cmd.Print(summary)
			return nil
		},
	}
	cmd.Flags().StringVar(&pgURL, "pg-url", "", "PostgreSQL connection URL (or set BN_PG_URL)")
	cmd.Flags().StringVar(&bloomDir, "dir", "",
		"directory holding the <curve>.bloom files (default "+defaultSmallNonceBloomDir+"; or BN_SMALL_NONCE_BLOOM_DIR)")
	cmd.Flags().StringVar(&stateDir, "state-dir", "",
		"directory for per-partition resume markers (default <dir>/.backfill-state)")
	cmd.Flags().IntVar(&maxBits, "max-bits", 32, "small-nonce bound k < 2^N; MUST match the built filters")
	cmd.Flags().Float64Var(&fp, "fp", 1e-6, "configured Bloom false-positive rate; MUST match the built filters")
	cmd.Flags().IntVar(&concurrency, "concurrency", 4,
		"partition worker goroutines (start ~4-6 on an HDD/ZFS pool; too high seek-thrashes the disks)")
	cmd.Flags().Float64Var(&highFactor, "fp-high-factor", 4.0,
		"flag a curve in the summary whose observed FP rate exceeds this multiple of --fp")
	return cmd
}

type bloomFilters struct {
	loaded map[int16]loadedBloom
	curves []int16
}

func (b *bloomFilters) Curves() []int16 { return b.curves }

func (b *bloomFilters) Probe(curve int16, r []byte) bool {
	lb, ok := b.loaded[curve]
	return ok && lb.filter.MayContainTwoSided(r)
}

func (b *bloomFilters) Confirm(curve int16, r []byte) (uint64, bool, error) {
	lb, ok := b.loaded[curve]
	if !ok {
		return 0, false, fmt.Errorf("small-nonce confirm for curve %d with no loaded filter", curve)
	}
	return lb.confirm.Resolve(r)
}

func openSmallNonceFilters(bloomDir string, maxBits int, fp float64, log *slog.Logger) (*bloomFilters, func(), error) {
	loaded := make(map[int16]loadedBloom)
	curves := make([]int16, 0)
	var closers []func() error
	closeAll := func() {
		for _, c := range closers {
			if cerr := c(); cerr != nil {
				log.Warn("small-nonce filter close failed", "err", cerr)
			}
		}
	}
	for _, sc := range smallbloom.SupportedCurves() {
		path := filepath.Join(bloomDir, sc.Name+".bloom")
		filter, lerr := smallbloom.OpenExisting(smallbloom.Params{
			Curve: sc.Curve, MaxBits: maxBits, FP: fp, Path: path,
		}, log)
		if errors.Is(lerr, smallbloom.ErrNotBuilt) {
			continue
		}
		if lerr != nil {
			closeAll()
			return nil, nil, fmt.Errorf("load small-nonce bloom for %s: %w", sc.Name, lerr)
		}
		closers = append(closers, filter.Close)
		confirm, cerr := smallbloom.NewConfirmer(sc.Curve, maxBits)
		if cerr != nil {
			closeAll()
			return nil, nil, fmt.Errorf("build small-nonce confirm for %s: %w", sc.Name, cerr)
		}
		loaded[sc.Curve] = loadedBloom{filter: filter, confirm: confirm}
		curves = append(curves, sc.Curve)
		log.Info("small-nonce filter loaded", "curve", sc.Name, "path", path, "max_bits", maxBits, "fp", fp)
	}
	if len(loaded) == 0 {
		closeAll()
		return nil, nil, fmt.Errorf("no small-nonce filters found in %s — build them with `bn build-small-nonce-bloom`", bloomDir)
	}
	return &bloomFilters{loaded: loaded, curves: curves}, closeAll, nil
}
