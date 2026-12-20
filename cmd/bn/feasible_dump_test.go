package main

import (
	"testing"

	"bn/internal/params"
)

const minimalConfigJSON = `{
  "curves": {
    "SECP256K1": {
      "reduction": "bkz", "reduction_params": {"block_size": 20},
      "algos": {
        "ECDSA": {
          "end": {
            "zero_prefix": {"bias_loss": 2, "min_bias": 6},
            "zero_suffix": {"bias_loss": 2, "min_bias": 6},
            "common_prefix": {"bias_loss": 2, "min_bias": 6},
            "common_suffix": {"bias_loss": 2, "min_bias": 6},
            "zero_prefix_normalized": {"bias_loss": 2, "min_bias": 6},
            "zero_suffix_normalized": {"bias_loss": 2, "min_bias": 6}
          },
          "offset": {"step": 8, "zero": {"bias_loss": 4, "min_bias": 16}, "common": {"bias_loss": 4, "min_bias": 16}}
        },
        "SCHNORR": {
          "end": {"zero_prefix": {"bias_loss": 2, "min_bias": 6}, "zero_suffix": {"bias_loss": 2, "min_bias": 6}}
        }
      }
    },
    "SECP384R1": {
      "reduction": "bkz", "reduction_params": {"block_size": 20},
      "algos": {
        "ECDSA": {"end": {"zero_prefix": {"bias_loss": 2, "min_bias": 8}, "zero_suffix": {"bias_loss": 2, "min_bias": 8}}}
      }
    }
  }
}`

func loadTestConfig(t *testing.T) *params.Config {
	t.Helper()
	cfg, err := params.LoadBytes([]byte(minimalConfigJSON))
	if err != nil {
		t.Fatalf("load test config: %v", err)
	}
	return cfg
}

func TestFeasibleDumpMatchesFeasibleDirectly(t *testing.T) {
	cfg := loadTestConfig(t)
	cases, err := dumpFeasibleCurve(cfg, "SECP256K1")
	if err != nil {
		t.Fatal(err)
	}
	if len(cases) == 0 {
		t.Fatal("no cases emitted")
	}
	code := params.CurveCode["SECP256K1"]
	for _, c := range cases {
		algo, ok := params.AlgoCode[c.Algo]
		if !ok {
			t.Fatalf("case carries unknown algo %q", c.Algo)
		}
		cells, err := cfg.Feasible(code, algo, c.Normalized, 0, c.CurrentCount)
		if err != nil {
			t.Fatal(err)
		}
		cnt, sha := cellsHash(cells, c.Normalized)
		if cnt != c.CellCount || sha != c.CellsSHA256 {
			t.Errorf("case (norm=%t,count=%d): dump=(%d,%s) feasible=(%d,%s)",
				c.Normalized, c.CurrentCount, c.CellCount, c.CellsSHA256, cnt, sha)
		}
		if c.Watermark != 0 {
			t.Errorf("watermark=%d, want 0 (one-shot backfill jump)", c.Watermark)
		}
	}
}

func TestDumpBothOrientations(t *testing.T) {
	cfg := loadTestConfig(t)
	cases, err := dumpFeasibleCurve(cfg, "SECP256K1")
	if err != nil {
		t.Fatal(err)
	}
	var sawRaw, sawNorm bool
	for _, c := range cases {
		sawRaw = sawRaw || !c.Normalized
		sawNorm = sawNorm || c.Normalized
	}
	if !sawRaw || !sawNorm {
		t.Errorf("orientations: raw=%t norm=%t, want both", sawRaw, sawNorm)
	}
}

func TestDumpCapPlateauSharesHash(t *testing.T) {
	cfg := loadTestConfig(t)
	cases, err := dumpFeasibleCurve(cfg, "SECP256K1")
	if err != nil {
		t.Fatal(err)
	}
	byCount := map[int]string{}
	maxCount := 0
	for _, c := range cases {
		if c.Normalized || c.Algo != "ECDSA" {
			continue
		}
		byCount[c.CurrentCount] = c.CellsSHA256
		if c.CurrentCount > maxCount {
			maxCount = c.CurrentCount
		}
	}
	var counts []int
	for k := range byCount {
		counts = append(counts, k)
	}
	if len(counts) < 2 {
		t.Fatal("need at least two counts")
	}
	top := byCount[maxCount]
	plateauShared := false
	for c, sha := range byCount {
		if c != maxCount && sha == top && c > 1 {
			plateauShared = true
			break
		}
	}
	if !plateauShared {
		t.Errorf("no plateau: the >CAP sentinel hash %s is not shared by any other count", top[:8])
	}
}

func TestDumpAllCurves(t *testing.T) {
	cfg := loadTestConfig(t)
	fix, err := dumpFeasible(cfg, "test-config.json", []byte(minimalConfigJSON), nil)
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	for _, c := range fix.Cases {
		seen[c.Curve] = true
	}
	wantCurves := len(params.CurveCode)
	if len(seen) != wantCurves {
		t.Errorf("dumped %d curves, want %d (all curves)", len(seen), wantCurves)
	}
	if fix.ConfigSHA256 == "" {
		t.Error("config_sha256 not recorded")
	}
	if fix.ConfigPath != "test-config.json" {
		t.Errorf("config_path=%q", fix.ConfigPath)
	}
}

func TestDumpOffsetExcludedCurveHasNoOffsetCells(t *testing.T) {
	cfg := loadTestConfig(t)
	code := params.CurveCode["SECP384R1"]
	cells, err := cfg.Feasible(code, params.AlgoCode["ECDSA"], false, 0, 400)
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range cells {
		if int(s.BiasPosition) > params.PositionOffsetBase {
			t.Fatalf("SECP384R1 emitted an offset cell at position %d (no offset block should mean no offsets)", s.BiasPosition)
		}
	}
	cases, err := dumpFeasibleCurve(cfg, "SECP384R1")
	if err != nil {
		t.Fatal(err)
	}
	if len(cases) == 0 {
		t.Fatal("SECP384R1 dump emitted no cases")
	}
}
