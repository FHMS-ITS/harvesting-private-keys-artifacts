package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"bn/internal/experiment"
	"bn/internal/params"
)

const testConfigJSON = `{
  "curves": { "SECP256K1": {
    "reduction": "bkz", "reduction_params": {"block_size": 20},
    "algos": { "ECDSA": {
      "end": {
        "zero_prefix": {"bias_loss": 2.0, "min_bias": 5}, "zero_suffix": {"bias_loss": 2.0, "min_bias": 5},
        "common_prefix": {"bias_loss": 2.0, "min_bias": 5}, "common_suffix": {"bias_loss": 2.0, "min_bias": 5},
        "zero_prefix_normalized": {"bias_loss": 2.0, "min_bias": 6}, "zero_suffix_normalized": {"bias_loss": 2.0, "min_bias": 6}
      },
      "offset": {"step": 8, "zero": {"bias_loss": 4.0, "min_bias": 15}, "common": {"bias_loss": 4.0, "min_bias": 15}}
    } }
  } }
}`

func TestExperimentRunRejectsOverrideWithCount(t *testing.T) {
	cfg := filepath.Join(t.TempDir(), "params.json")
	if err := os.WriteFile(cfg, []byte(testConfigJSON), 0o644); err != nil {
		t.Fatal(err)
	}
	cmd := experimentRunCmd()
	cmd.SilenceUsage, cmd.SilenceErrors = true, true
	cmd.SetArgs([]string{
		"--pg-url", "postgres://localhost/unused",
		"--attack-params-config", cfg,
		"--source", "bitcoin", "--curve", "secp256k1", "--algo", "ecdsa",
		"--type", "common", "--position", "offset", "--offset-step", "128",
		"--bias", "12", "--count", "64", "--bias-loss", "3",
	})
	err := cmd.Execute()
	if err == nil || !strings.Contains(err.Error(), "bias-loss") {
		t.Fatalf("want a fail-loud error naming bias-loss, got %v", err)
	}
}

func TestExpandRange(t *testing.T) {
	ok := map[string][]int{
		"12":    {12},
		"8..12": {8, 9, 10, 11, 12},
		"5..5":  {5},
	}
	for in, want := range ok {
		got, err := expandRange("bias", in)
		if err != nil {
			t.Errorf("expandRange(%q): %v", in, err)
			continue
		}
		if len(got) != len(want) {
			t.Errorf("expandRange(%q)=%v, want %v", in, got, want)
			continue
		}
		for i := range want {
			if got[i] != want[i] {
				t.Errorf("expandRange(%q)=%v, want %v", in, got, want)
				break
			}
		}
	}
	for _, bad := range []string{"", "8..", "..12", "bogus", "12..8"} {
		if _, err := expandRange("bias", bad); err == nil {
			t.Errorf("expandRange(%q) should error", bad)
		}
	}
}

func TestDecodePubkeys(t *testing.T) {
	if got, err := decodePubkeys(nil); err != nil || got != nil {
		t.Fatalf("decodePubkeys(nil)=%v,%v", got, err)
	}
	got, err := decodePubkeys([]string{"0xdead", "beef"})
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || got[0][0] != 0xde || got[1][1] != 0xef {
		t.Fatalf("decodePubkeys = %x", got)
	}
	if _, err := decodePubkeys([]string{"xyz"}); err == nil {
		t.Error("non-hex pubkey must error")
	}
}

func TestParseBiasType(t *testing.T) {
	if c, _ := parseBiasType("zero"); c != params.BiasTypeZeroCode {
		t.Errorf("zero=%d", c)
	}
	if c, _ := parseBiasType("common"); c != params.BiasTypeCommonCode {
		t.Errorf("common=%d", c)
	}
	if _, err := parseBiasType("bogus"); err == nil {
		t.Error("bogus bias type must error")
	}
}

func TestProvenanceJSON(t *testing.T) {
	loss := 3.0
	spec := experiment.Spec{
		Source: "bitcoin", Position: "offset", Offsets: []int{128}, Biases: []int{12},
		Mode: experiment.CountAtBreakover, BiasLossOverride: &loss,
	}
	b, err := provenanceJSON(spec, "secp256k1", "ecdsa", "common", 200)
	if err != nil {
		t.Fatal(err)
	}
	var got map[string]any
	if err := json.Unmarshal(b, &got); err != nil {
		t.Fatalf("provenance is not valid JSON: %v", err)
	}
	if got["count_mode"] != "at-breakover" || got["bias_loss"] != 3.0 || got["source"] != "bitcoin" {
		t.Errorf("provenance = %v", got)
	}
}
