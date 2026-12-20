package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"sort"
	"strconv"

	"github.com/spf13/cobra"

	"bn/internal/params"
)

const feasibleFixtureSchema = "bn.backfill.feasible-fixture/v2"

const cellFormat = "bias_type|bias_position|bias_offset|bias_size|signature_count|normalized|eliminate_alpha|centering|reconcile_orientation"

type feasibleCase struct {
	Curve        string `json:"curve"`
	Algo         string `json:"algo"`
	Normalized   bool   `json:"normalized"`
	Watermark    int    `json:"watermark"`
	CurrentCount int    `json:"current_count"`
	CellCount    int    `json:"cell_count"`
	CellsSHA256  string `json:"cells_sha256"`
}

type feasibleFixture struct {
	Schema       string         `json:"schema"`
	ConfigPath   string         `json:"config_path"`
	ConfigSHA256 string         `json:"config_sha256"`
	CellFormat   string         `json:"cell_format"`
	Cases        []feasibleCase `json:"cases"`
}

func feasibleDumpCmd() *cobra.Command {
	var configPath, out string
	var curves []string
	cmd := &cobra.Command{
		Use:   "feasible-dump",
		Short: "Emit the golden Feasible cell-set fixture for the backfill estimator's parity test",
		Long: `Dump the production scheduler's Feasible cell-sets for sampled
(curve, normalized, watermark=0, current_count) coordinates, as a SHA-256 per
case over the full scheduler coordinate (Feasible output + the derived centering
/ reconcile_orientation flags). The Python backfill estimator reimplements
Feasible and a parity test asserts it reproduces this fixture exactly, pinning
the cross-language mirror.

--config (the formula params.json) and --out are required; no guessed defaults.
--curve narrows to specific curves (repeatable); omitted dumps all nine (the 7
Weierstrass curves + Ed25519/Ed448). The fixture embeds the config's SHA-256 so
it cannot silently age past a constants change (regenerate with the
feasible-fixture pixi task).`,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if configPath == "" {
				return fmt.Errorf("--config is required")
			}
			if out == "" {
				return fmt.Errorf("--out is required")
			}
			raw, err := os.ReadFile(configPath)
			if err != nil {
				return fmt.Errorf("read config %s: %w", configPath, err)
			}
			cfg, err := params.LoadBytes(raw)
			if err != nil {
				return fmt.Errorf("load config %s: %w", configPath, err)
			}
			fix, err := dumpFeasible(cfg, configPath, raw, curves)
			if err != nil {
				return err
			}
			return writeFixture(out, fix)
		},
	}
	cmd.Flags().StringVar(&configPath, "config", "", "Path to the formula params.json (required)")
	cmd.Flags().StringVar(&out, "out", "", "Output fixture path (required)")
	cmd.Flags().StringSliceVar(&curves, "curve", nil, "Curve(s) to dump (repeatable); omitted = all nine")
	return cmd
}

func dumpFeasible(cfg *params.Config, configPath string, configBytes []byte, curves []string) (feasibleFixture, error) {
	if len(curves) == 0 {
		for name := range params.CurveCode {
			curves = append(curves, name)
		}
	}
	sort.Strings(curves)
	sum := sha256.Sum256(configBytes)
	fix := feasibleFixture{
		Schema:       feasibleFixtureSchema,
		ConfigPath:   configPath,
		ConfigSHA256: hex.EncodeToString(sum[:]),
		CellFormat:   cellFormat,
	}
	for _, name := range curves {
		cases, err := dumpFeasibleCurve(cfg, name)
		if err != nil {
			return feasibleFixture{}, err
		}
		fix.Cases = append(fix.Cases, cases...)
	}
	return fix, nil
}

func dumpFeasibleCurve(cfg *params.Config, curveName string) ([]feasibleCase, error) {
	code, ok := params.CurveCode[curveName]
	if !ok {
		return nil, fmt.Errorf("unknown curve %q", curveName)
	}
	var cases []feasibleCase
	for _, algoCode := range params.AlgosForCurve(code) {
		algoName, ok := params.AlgoName(algoCode)
		if !ok {
			return nil, fmt.Errorf("curve %s: unknown algo code %d", curveName, algoCode)
		}
		maxCAP, err := maxCAPFor(cfg, code, algoCode)
		if err != nil {
			return nil, err
		}
		counts := sweepCounts(maxCAP)
		for _, normalized := range []bool{false, true} {
			for _, count := range counts {
				cells, err := cfg.Feasible(code, algoCode, normalized, 0, count)
				if err != nil {
					return nil, err
				}
				cnt, sha := cellsHash(cells, normalized)
				cases = append(cases, feasibleCase{
					Curve:        curveName,
					Algo:         algoName,
					Normalized:   normalized,
					Watermark:    0,
					CurrentCount: count,
					CellCount:    cnt,
					CellsSHA256:  sha,
				})
			}
		}
	}
	return cases, nil
}

func maxCAPFor(cfg *params.Config, code, algoCode int16) (int, error) {
	const sentinel = 1 << 20
	maxCAP := 0
	for _, normalized := range []bool{false, true} {
		cells, err := cfg.Feasible(code, algoCode, normalized, 0, sentinel)
		if err != nil {
			return 0, err
		}
		for _, s := range cells {
			if s.SignatureCount > maxCAP {
				maxCAP = s.SignatureCount
			}
		}
	}
	return maxCAP, nil
}

func sweepCounts(maxCAP int) []int {
	if maxCAP == 0 {
		return []int{1}
	}
	counts := make([]int, 0, maxCAP+2)
	for c := 1; c <= maxCAP; c++ {
		counts = append(counts, c)
	}
	counts = append(counts, maxCAP+1, 2*maxCAP)
	return counts
}

func cellsHash(cells []params.Scheduled, sourceNormalized bool) (int, string) {
	lines := make([]string, len(cells))
	for i, s := range cells {
		lines[i] = canonicalCellString(s, sourceNormalized)
	}
	sort.Strings(lines)
	h := sha256.New()
	for _, l := range lines {
		h.Write([]byte(l))
		h.Write([]byte{'\n'})
	}
	return len(cells), hex.EncodeToString(h.Sum(nil))
}

func canonicalCellString(s params.Scheduled, sourceNormalized bool) string {
	var biasType string
	switch s.BiasType {
	case params.BiasTypeZeroCode:
		biasType = "zero"
	case params.BiasTypeCommonCode:
		biasType = "common"
	default:
		panic(fmt.Sprintf("feasible-dump: Feasible emitted unknown bias_type code %d", s.BiasType))
	}
	var position, offset string
	switch {
	case s.BiasPosition == params.BiasPositionPrefixCode:
		position, offset = "prefix", "-"
	case s.BiasPosition == params.BiasPositionSuffixCode:
		position, offset = "suffix", "-"
	case int(s.BiasPosition) > params.PositionOffsetBase:
		position, offset = "offset", strconv.Itoa(int(s.BiasPosition)-params.PositionOffsetBase)
	default:
		panic(fmt.Sprintf("feasible-dump: Feasible emitted unknown bias_position code %d", s.BiasPosition))
	}
	centering := params.CenteringFor(s.BiasType, s.BiasPosition, s.Normalized)
	reconcile := params.ReconcileOrientationFor(s.BiasType, s.BiasPosition, sourceNormalized)
	return fmt.Sprintf("%s|%s|%s|%d|%d|%t|%t|%t|%t",
		biasType, position, offset, s.BiasSize, s.SignatureCount,
		s.Normalized, s.EliminateAlpha, centering, reconcile)
}

func writeFixture(out string, fix feasibleFixture) (err error) {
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
	if err := enc.Encode(&fix); err != nil {
		return fmt.Errorf("encode fixture: %w", err)
	}
	return nil
}
