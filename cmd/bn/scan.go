package main

import (
	"encoding/json"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/spf13/cobra"

	"bn/internal/backfill"
	"bn/internal/params"
	"bn/internal/telemetry"
	v1 "bn/schemas/gen/go/biased_nonces/v1"
)

const histogramSchema = "bn.backfill.histogram/v1"

type histogramJSON struct {
	Schema            string           `json:"schema"`
	File              string           `json:"file"`
	FileSizeBytes     int64            `json:"file_size_bytes"`
	Curve             string           `json:"curve"`
	Algo              string           `json:"algo"`
	Normalized        bool             `json:"normalized"`
	ScannedAt         string           `json:"scanned_at"`
	Pubkeys           int64            `json:"pubkeys"`
	Signatures        int64            `json:"signatures"`
	MaxSignatureCount int              `json:"max_signature_count"`
	ElapsedSec        float64          `json:"elapsed_sec"`
	Truncated         bool             `json:"truncated"`
	Hist              map[string]int64 `json:"hist"`
}

func scanCmd() *cobra.Command {
	var from, curveName, algoName, out string
	cmd := &cobra.Command{
		Use:   "scan",
		Short: "Scan a legacy msgpack file into a per-pubkey signature-count histogram",
		Long: `Stream one pre-rewrite msgpack file and emit the per-pubkey
signature-count histogram the backfill core-hour estimator sums over.

--from is required. --curve and --algo come from the explicit flag OR a
recognized token in the file's base name (same strict, fail-loud matching as
'bn backfill'). --normalized (the source's ECDSA low_s / Schnorr even-Y
orientation) is REQUIRED — it selects the zero prefix/suffix band in
the scheduler, so it must be stated, never defaulted.

The count is always the number of distinct (r, msg_hash) tuples per pubkey — the
honest watermark delta the backfill schedules against (the ingest worker dedups
(r, msg_hash) before insert).

A msgpack decode error ABORTS (corruption); there is no skip-and-continue. The
result is written to --out (or stdout) as histogram.json.`,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if from == "" {
				return fmt.Errorf("--from is required")
			}
			curve, err := resolveCurve(curveName, from)
			if err != nil {
				return err
			}
			algo, err := resolveAlgo(algoName, from)
			if err != nil {
				return err
			}
			if !cmd.Flags().Changed("normalized") {
				return fmt.Errorf("--normalized is required (true|false): the source's low_s/even-Y orientation")
			}
			normalized, err := cmd.Flags().GetBool("normalized")
			if err != nil {
				return err
			}
			args := backfill.ScanArgs{
				From:       from,
				Curve:      curve,
				Algo:       algo,
				Normalized: normalized,
			}
			fi, err := os.Stat(from)
			if err != nil {
				return fmt.Errorf("stat %s: %w", from, err)
			}
			log := telemetry.NewLogger(slog.LevelInfo)
			ctx, stop := signal.NotifyContext(cmd.Context(), syscall.SIGINT, syscall.SIGTERM)
			defer stop()
			curveCanon, algoCanon, err := canonicalNames(curve, algo)
			if err != nil {
				return err
			}
			start := time.Now()
			res, err := backfill.ScanRun(ctx, args, log)
			if err != nil {
				return err
			}
			h := histogramJSON{
				Schema:            histogramSchema,
				File:              from,
				FileSizeBytes:     fi.Size(),
				Curve:             curveCanon,
				Algo:              algoCanon,
				Normalized:        normalized,
				ScannedAt:         start.UTC().Format(time.RFC3339),
				Pubkeys:           res.Pubkeys,
				Signatures:        res.Signatures,
				MaxSignatureCount: res.MaxSignatureCount,
				ElapsedSec:        time.Since(start).Seconds(),
				Truncated:         false,
				Hist:              histToStringKeys(res.Hist),
			}
			return writeHistogram(cmd, out, h)
		},
	}
	cmd.Flags().StringVar(&from, "from", "", "Path to the msgpack file to scan (required)")
	cmd.Flags().StringVar(&curveName, "curve", "", "Curve name (case-insensitive); inferred from a recognized token in --from's filename if omitted")
	cmd.Flags().StringVar(&algoName, "algo", "", "Signature algorithm: ECDSA | SCHNORR (case-insensitive); inferred from the filename if omitted")
	cmd.Flags().Bool("normalized", false, "REQUIRED: the source's orientation (true=low_s/even-Y, false=raw); selects the zero prefix/suffix band")
	cmd.Flags().StringVar(&out, "out", "", "Output histogram.json path (default: stdout)")
	return cmd
}

func canonicalNames(curve v1.Curve, algo v1.Algo) (string, string, error) {
	cn := strings.TrimPrefix(curve.String(), "CURVE_")
	if _, ok := params.CurveCode[cn]; !ok {
		return "", "", fmt.Errorf("no canonical name for curve %v (got %q)", curve, cn)
	}
	an := strings.TrimPrefix(algo.String(), "ALGO_")
	if _, ok := params.AlgoCode[an]; !ok {
		return "", "", fmt.Errorf("no canonical name for algo %v (got %q)", algo, an)
	}
	return cn, an, nil
}

func histToStringKeys(h map[int]int64) map[string]int64 {
	keys := make([]int, 0, len(h))
	for k := range h {
		keys = append(keys, k)
	}
	sort.Ints(keys)
	out := make(map[string]int64, len(h))
	for _, k := range keys {
		out[strconv.Itoa(k)] = h[k]
	}
	return out
}

func writeHistogram(cmd *cobra.Command, out string, h histogramJSON) (err error) {
	if out == "" {
		enc := json.NewEncoder(cmd.OutOrStdout())
		enc.SetIndent("", "  ")
		return enc.Encode(&h)
	}
	f, err := os.Create(out)
	if err != nil {
		return fmt.Errorf("create %s: %w", out, err)
	}
	defer func() {
		if cerr := f.Close(); cerr != nil && err == nil {
			err = fmt.Errorf("close %s: %w", out, cerr)
		}
	}()
	enc := json.NewEncoder(f)
	enc.SetIndent("", "  ")
	if err := enc.Encode(&h); err != nil {
		return fmt.Errorf("encode histogram: %w", err)
	}
	return nil
}
