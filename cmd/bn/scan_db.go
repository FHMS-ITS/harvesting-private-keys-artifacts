package main

import (
	"fmt"
	"path/filepath"
	"time"

	"github.com/spf13/cobra"

	"bn/internal/pgstore"
	v1 "bn/schemas/gen/go/biased_nonces/v1"
)

func scanDBCmd() *cobra.Command {
	var pgURL, sourceName, curveName, algoName, out, outDir string
	var all, activeOnly bool
	cmd := &cobra.Command{
		Use:   "scan-db",
		Short: "Build the backfill estimator histogram(s) from bn.keys.signature_count",
		Long: `Build the per-pubkey signature-count histogram(s) the backfill core-hour
estimator consumes directly from bn.keys.signature_count, instead of
scanning a legacy msgpack file.

Two modes (exactly one):
  --all --out-dir DIR                       every real (source,curve,algo) triple,
                                            one <source>.<CURVE>.<ALGO>.json each,
                                            from a SINGLE scan.
  --source S --curve C --algo A [--out F]   one triple (F, or stdout).

The @pooled sentinel and signature_count=0 rows are excluded. By default every key
status is counted (the whole-source re-run); --active-only restricts to still-ACTIVE
keys. Run with ingest quiescent for a reproducible snapshot.`,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if all {
				if sourceName != "" || curveName != "" || algoName != "" || out != "" {
					return fmt.Errorf("--all is exclusive with --source/--curve/--algo/--out")
				}
				if outDir == "" {
					return fmt.Errorf("--all requires --out-dir")
				}
			} else {
				if sourceName == "" || curveName == "" || algoName == "" {
					return fmt.Errorf("give --all (with --out-dir), or all of --source/--curve/--algo for one triple")
				}
				if outDir != "" {
					return fmt.Errorf("--out-dir is for --all only; use --out for a single triple")
				}
			}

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
			store := pgstore.New(pool)

			q := pgstore.CountHistogramQuery{ActiveOnly: activeOnly}
			if !all {
				curve, err := parseCurve(curveName)
				if err != nil {
					return err
				}
				algo, err := parseAlgo(algoName)
				if err != nil {
					return err
				}
				exists, err := store.SourceExists(ctx, sourceName)
				if err != nil {
					return fmt.Errorf("check source %q: %w", sourceName, err)
				}
				if !exists {
					return fmt.Errorf("source %q is not registered in bn.sources", sourceName)
				}
				q.Source, q.Curve, q.Algo = sourceName, int16(curve), int16(algo)
			}

			start := time.Now()
			hists, err := store.SignatureCountHistograms(ctx, q)
			if err != nil {
				return err
			}
			elapsed := time.Since(start).Seconds()

			if !all {
				if len(hists) == 0 {
					return fmt.Errorf("no keys with signature_count>=1 for %s/%s/%s", sourceName, curveName, algoName)
				}
				hj, err := histogramFromCount(hists[0], start, elapsed)
				if err != nil {
					return err
				}
				return writeHistogram(cmd, out, hj)
			}

			for _, ch := range hists {
				hj, err := histogramFromCount(ch, start, elapsed)
				if err != nil {
					return err
				}
				path := filepath.Join(outDir, fmt.Sprintf("%s.%s.%s.json", ch.Source, hj.Curve, hj.Algo))
				if err := writeHistogram(cmd, path, hj); err != nil {
					return err
				}
				cmd.Printf("%s  (%d pubkeys, %d signatures, maxN %d)\n", path, hj.Pubkeys, hj.Signatures, hj.MaxSignatureCount)
			}
			cmd.Printf("scan-db: wrote %d histogram(s) to %s\n", len(hists), outDir)
			return nil
		},
	}
	cmd.Flags().StringVar(&pgURL, "pg-url", "", "PostgreSQL connection URL (or set BN_PG_URL)")
	cmd.Flags().BoolVar(&all, "all", false, "Emit every (source,curve,algo) triple from one scan (requires --out-dir)")
	cmd.Flags().StringVar(&outDir, "out-dir", "", "Output directory for --all (one file per triple)")
	cmd.Flags().StringVar(&sourceName, "source", "", "Single-triple mode: source name (must be registered)")
	cmd.Flags().StringVar(&curveName, "curve", "", "Single-triple mode: curve (e.g. SECP256K1)")
	cmd.Flags().StringVar(&algoName, "algo", "", "Single-triple mode: ECDSA | SCHNORR | EDDSA")
	cmd.Flags().StringVar(&out, "out", "", "Single-triple mode: output histogram.json path (default stdout)")
	cmd.Flags().BoolVar(&activeOnly, "active-only", false, "Count only still-ACTIVE (status=1) keys (remaining-work estimate); default counts all statuses")
	return cmd
}

func histogramFromCount(ch pgstore.CountHistogram, scannedAt time.Time, elapsedSec float64) (histogramJSON, error) {
	curveCanon, algoCanon, err := canonicalNames(v1.Curve(ch.Curve), v1.Algo(ch.Algo))
	if err != nil {
		return histogramJSON{}, err
	}
	return histogramJSON{
		Schema:            histogramSchema,
		File:              fmt.Sprintf("postgres bn.keys source=%s curve=%s algo=%s", ch.Source, curveCanon, algoCanon),
		FileSizeBytes:     0,
		Curve:             curveCanon,
		Algo:              algoCanon,
		Normalized:        ch.Normalized,
		ScannedAt:         scannedAt.UTC().Format(time.RFC3339),
		Pubkeys:           ch.Pubkeys,
		Signatures:        ch.Signatures,
		MaxSignatureCount: ch.MaxSignatureCount,
		ElapsedSec:        elapsedSec,
		Truncated:         false,
		Hist:              histToStringKeys(ch.Hist),
	}, nil
}
