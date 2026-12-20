package main

import (
	"bufio"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"time"

	"github.com/spf13/cobra"

	"bn/internal/aedetect"
	"bn/internal/params"
	"bn/internal/telemetry"
)

const (
	aeAlgebraicSchema   = "bn.ae.e2-algebraic/v1"
	aeLatticeJobsSchema = "bn.ae.e2-lattice-jobs/v1"
)

type aeDetectFlags struct {
	dataset, config, bloomDir string
	bloomMaxBits              int
	bloomFP                   float64
	reuseDeadline             time.Duration
	algebraicOut, jobsOut     string
}

func (f aeDetectFlags) validate() error {
	switch {
	case f.dataset == "":
		return fmt.Errorf("--dataset is required")
	case f.config == "":
		return fmt.Errorf("--config is required")
	case f.bloomDir == "":
		return fmt.Errorf("--bloom-dir is required")
	case f.bloomMaxBits <= 0:
		return fmt.Errorf("--bloom-max-bits is required (> 0)")
	case f.bloomFP <= 0:
		return fmt.Errorf("--bloom-fp is required (> 0)")
	case f.reuseDeadline <= 0:
		return fmt.Errorf("--reuse-deadline is required (> 0)")
	case f.algebraicOut == "":
		return fmt.Errorf("--algebraic-out is required")
	case f.jobsOut == "":
		return fmt.Errorf("--jobs-out is required")
	}
	return nil
}

func aeDetectCmd() *cobra.Command {
	var f aeDetectFlags
	cmd := &cobra.Command{
		Use:   "ae-detect",
		Short: "Artifact evaluation E2: run the production detectors over a blind dataset (offline)",
		Long: `Reads an E2 dataset (bn.ae.e2-dataset/v1), validates every bundle at the production API
and queue boundaries, runs the ingest single-signature checks, the Bloom + BSGS inline small-nonce
recovery and the reuse component solver, and writes every verified recovery to --algebraic-out.
Plans each key's config-mode ladder (watermark 0, oldest-N embeds) into --jobs-out.
Every flag is required; --bloom-max-bits must equal the dataset's small_nonce_bits.`,
		RunE: func(_ *cobra.Command, _ []string) error {
			if err := f.validate(); err != nil {
				return err
			}
			return runAEDetect(f, telemetry.NewLogger(slog.LevelWarn))
		},
	}
	cmd.Flags().StringVar(&f.dataset, "dataset", "", "E2 dataset JSONL (required)")
	cmd.Flags().StringVar(&f.config, "config", "", "formula attack-params.json (required)")
	cmd.Flags().StringVar(&f.bloomDir, "bloom-dir", "", "directory of built <curve>.bloom files (required)")
	cmd.Flags().IntVar(&f.bloomMaxBits, "bloom-max-bits", 0, "small-nonce width the filters were built for (required)")
	cmd.Flags().Float64Var(&f.bloomFP, "bloom-fp", 0, "false-positive rate the filters were built for (required)")
	cmd.Flags().DurationVar(&f.reuseDeadline, "reuse-deadline", 0, "per-component reuse sign-search deadline (required)")
	cmd.Flags().StringVar(&f.algebraicOut, "algebraic-out", "", "output JSONL of algebraic findings (required)")
	cmd.Flags().StringVar(&f.jobsOut, "jobs-out", "", "output JSONL of per-key lattice job batches (required)")
	return cmd
}

func runAEDetect(f aeDetectFlags, log *slog.Logger) error {
	rawCfg, err := os.ReadFile(f.config)
	if err != nil {
		return fmt.Errorf("read config %s: %w", f.config, err)
	}
	cfg, err := params.LoadBytes(rawCfg)
	if err != nil {
		return fmt.Errorf("load config %s: %w", f.config, err)
	}
	cfgSum := sha256.Sum256(rawCfg)
	cfgSHA := hex.EncodeToString(cfgSum[:])
	ds, err := aedetect.LoadDataset(f.dataset)
	if err != nil {
		return err
	}
	if ds.ConfigSHA256 != cfgSHA {
		return fmt.Errorf("dataset was generated for config sha256 %s, --config has %s", ds.ConfigSHA256, cfgSHA)
	}
	if ds.SmallNonceBits != f.bloomMaxBits {
		return fmt.Errorf("--bloom-max-bits %d != dataset small_nonce_bits %d", f.bloomMaxBits, ds.SmallNonceBits)
	}
	blooms, err := aedetect.OpenBlooms(f.bloomDir, ds.Curves(), f.bloomMaxBits, f.bloomFP, log)
	if err != nil {
		return err
	}
	findings, sum, detErr := aedetect.DetectAlgebraic(ds, blooms, f.reuseDeadline, log)
	if cerr := blooms.Close(); cerr != nil {
		return errors.Join(detErr, cerr)
	}
	if detErr != nil {
		return detErr
	}
	if err := writeAlgebraic(f.algebraicOut, ds.SHA256, f.bloomMaxBits, findings, sum); err != nil {
		return err
	}
	jobs, err := aedetect.PlanLattice(ds, cfg)
	if err != nil {
		return err
	}
	return writeLatticeJobs(f.jobsOut, ds.SHA256, cfgSHA, jobs)
}

func writeJSONL(path string, lines []any) (err error) {
	out, err := os.Create(path)
	if err != nil {
		return fmt.Errorf("create %s: %w", path, err)
	}
	defer func() {
		if cerr := out.Close(); cerr != nil && err == nil {
			err = fmt.Errorf("close %s: %w", path, cerr)
		}
	}()
	w := bufio.NewWriter(out)
	enc := json.NewEncoder(w)
	for _, l := range lines {
		if err := enc.Encode(l); err != nil {
			return fmt.Errorf("write %s: %w", path, err)
		}
	}
	if err := w.Flush(); err != nil {
		return fmt.Errorf("flush %s: %w", path, err)
	}
	return nil
}

type aeAlgebraicHeader struct {
	Schema        string `json:"schema"`
	DatasetSHA256 string `json:"dataset_sha256"`
	BloomMaxBits  int    `json:"bloom_max_bits"`
}

type aeFindingLine struct {
	KeyID      string `json:"key_id"`
	Detector   string `json:"detector"`
	PrivateKey string `json:"private_key"`
}

type aeSummaryLine struct {
	Summary aedetect.Summary `json:"summary"`
}

func writeAlgebraic(path, datasetSHA string, bloomBits int, findings []aedetect.Finding, sum aedetect.Summary) error {
	lines := []any{aeAlgebraicHeader{Schema: aeAlgebraicSchema, DatasetSHA256: datasetSHA, BloomMaxBits: bloomBits}}
	for _, fd := range findings {
		lines = append(lines, aeFindingLine{KeyID: fd.KeyID, Detector: fd.Detector, PrivateKey: hex.EncodeToString(fd.PrivateKey)})
	}
	lines = append(lines, aeSummaryLine{Summary: sum})
	return writeJSONL(path, lines)
}

type aeJobsHeader struct {
	Schema        string `json:"schema"`
	DatasetSHA256 string `json:"dataset_sha256"`
	ConfigSHA256  string `json:"config_sha256"`
}

type aeJobsLine struct {
	KeyID       string `json:"key_id"`
	LadderCells int    `json:"ladder_cells"`
	LadderJobs  int    `json:"ladder_jobs"`
	Batch       string `json:"batch"`
}

func writeLatticeJobs(path, datasetSHA, cfgSHA string, jobs []aedetect.KeyJobs) error {
	lines := []any{aeJobsHeader{Schema: aeLatticeJobsSchema, DatasetSHA256: datasetSHA, ConfigSHA256: cfgSHA}}
	for _, kj := range jobs {
		lines = append(lines, aeJobsLine{
			KeyID: kj.KeyID, LadderCells: kj.LadderCells, LadderJobs: kj.LadderJobs,
			Batch: base64.StdEncoding.EncodeToString(kj.Batch),
		})
	}
	return writeJSONL(path, lines)
}
