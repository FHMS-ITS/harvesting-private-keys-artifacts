package main

import (
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"bn/internal/smallbloom"
	"bn/internal/telemetry"
)

func buildSmallNonceBloomCmd() *cobra.Command {
	var dir string
	var curveNames []string
	var maxBits int
	var fp float64
	cmd := &cobra.Command{
		Use:   "build-small-nonce-bloom",
		Short: "Build + persist the resident small-nonce Bloom filters",
		RunE: func(_ *cobra.Command, _ []string) error {
			if dir == "" {
				dir = os.Getenv("BN_SMALL_NONCE_BLOOM_DIR")
			}
			if dir == "" {
				dir = defaultSmallNonceBloomDir
			}
			if err := os.MkdirAll(dir, 0o755); err != nil {
				return fmt.Errorf("create bloom dir %s: %w", dir, err)
			}
			targets, err := selectBloomCurves(curveNames)
			if err != nil {
				return err
			}
			log := telemetry.NewLogger(slog.LevelInfo)
			for _, sc := range targets {
				path := filepath.Join(dir, sc.Name+".bloom")
				log.Info("building small-nonce bloom", "curve", sc.Name, "path", path, "max_bits", maxBits, "fp", fp)
				start := time.Now()
				f, err := smallbloom.Open(smallbloom.Params{
					Curve: sc.Curve, MaxBits: maxBits, FP: fp, Path: path,
				}, log)
				if err != nil {
					return fmt.Errorf("build %s: %w", sc.Name, err)
				}
				f.Close()
				log.Info("built small-nonce bloom", "curve", sc.Name, "took", time.Since(start))
			}
			log.Info("small-nonce bloom build complete", "dir", dir, "curves", len(targets))
			return nil
		},
	}
	cmd.Flags().StringVar(&dir, "dir", "",
		"output directory for the <curve>.bloom files (default "+defaultSmallNonceBloomDir+
			"; or BN_SMALL_NONCE_BLOOM_DIR). Use an SSD/RAM tier, never the HDD pool.")
	cmd.Flags().StringSliceVar(&curveNames, "curves", nil,
		"curves to build (comma-separated names, e.g. secp256k1,ed25519); default all supported")
	cmd.Flags().IntVar(&maxBits, "max-bits", 32,
		"detect nonces k < 2^N (max 32); must match the worker's --small-nonce-bloom-max-bits")
	cmd.Flags().Float64Var(&fp, "fp", 1e-6,
		"false-positive rate; sets RAM (1e-6 ≈ 14.4 GB/curve at 32 bits, 1e-4 ≈ 9.6 GB)")
	return cmd
}

func selectBloomCurves(names []string) ([]smallbloom.SupportedCurve, error) {
	all := smallbloom.SupportedCurves()
	if len(names) == 0 {
		return all, nil
	}
	byName := make(map[string]smallbloom.SupportedCurve, len(all))
	var supported []string
	for _, sc := range all {
		byName[sc.Name] = sc
		supported = append(supported, sc.Name)
	}
	out := make([]smallbloom.SupportedCurve, 0, len(names))
	for _, n := range names {
		sc, ok := byName[n]
		if !ok {
			return nil, fmt.Errorf("unknown curve %q for the small-nonce bloom; supported: %s", n, strings.Join(supported, ", "))
		}
		out = append(out, sc)
	}
	return out, nil
}
