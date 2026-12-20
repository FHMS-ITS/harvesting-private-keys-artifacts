package params

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func shippedConfigPath(t *testing.T) string {
	t.Helper()
	_, file, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("runtime.Caller failed")
	}
	root := filepath.Join(filepath.Dir(file), "..", "..")
	return filepath.Join(root, "config", "attack-params.json")
}

func loadShipped(t *testing.T) *Config {
	t.Helper()
	c, err := Load(shippedConfigPath(t))
	if err != nil {
		t.Fatalf("load shipped attack-params.json: %v", err)
	}
	return c
}

func testConfig(t *testing.T) *Config {
	t.Helper()
	c, err := LoadBytes([]byte(`{
	  "curves": {
	    "SECP256K1": {
	      "reduction": "bkz", "reduction_params": {"block_size": 20},
	      "algos": {
	        "ECDSA": {
	          "end": {
	            "zero_prefix": {"bias_loss": 2.0, "min_bias": 5},
	            "zero_suffix": {"bias_loss": 2.0, "min_bias": 5},
	            "common_prefix": {"bias_loss": 2.0, "min_bias": 5},
	            "common_suffix": {"bias_loss": 2.0, "min_bias": 5},
	            "zero_prefix_normalized": {"bias_loss": 2.0, "min_bias": 6},
	            "zero_suffix_normalized": {"bias_loss": 2.0, "min_bias": 6}
	          },
	          "offset": {"step": 8, "zero": {"bias_loss": 4.0, "min_bias": 15}, "common": {"bias_loss": 4.0, "min_bias": 15}}
	        }
	      }
	    },
	    "SECP384R1": {
	      "reduction": "bkz", "reduction_params": {"block_size": 20},
	      "algos": {
	        "ECDSA": { "end": {"zero_prefix": {"bias_loss": 2.0, "min_bias": 8}, "zero_suffix": {"bias_loss": 2.0, "min_bias": 8}} }
	      }
	    }
	  }
	}`))
	if err != nil {
		t.Fatalf("load test config: %v", err)
	}
	return c
}

func ecdsa() int16 { return AlgoCode["ECDSA"] }

func TestEliminateAlphaForByPosition(t *testing.T) {
	cases := []struct {
		name string
		pos  int16
		want bool
	}{
		{"prefix", BiasPositionPrefixCode, true},
		{"suffix", BiasPositionSuffixCode, true},
		{"offset 8", PositionOffsetBase + 8, false},
		{"offset 128", PositionOffsetBase + 128, false},
	}
	for _, tc := range cases {
		if got := EliminateAlphaFor(tc.pos); got != tc.want {
			t.Errorf("EliminateAlphaFor(%s=%d)=%t, want %t", tc.name, tc.pos, got, tc.want)
		}
	}
}

func TestFeasibleDerivesEliminateAlpha(t *testing.T) {
	c := testConfig(t)
	got, err := c.Feasible(CurveCode["SECP256K1"], ecdsa(), false, 0, 256)
	if err != nil {
		t.Fatal(err)
	}
	var sawOffset, sawEnd bool
	for _, s := range got {
		if int(s.BiasPosition) > PositionOffsetBase {
			sawOffset = true
			if s.EliminateAlpha {
				t.Errorf("offset cell bp=%d must retain alpha", s.BiasPosition)
			}
		} else {
			sawEnd = true
			if !s.EliminateAlpha {
				t.Errorf("end cell bp=%d must eliminate alpha", s.BiasPosition)
			}
		}
	}
	if !sawOffset || !sawEnd {
		t.Fatalf("expected both offset and end cells (offset=%t end=%t)", sawOffset, sawEnd)
	}
}

func TestLoadRejectsMalformed(t *testing.T) {
	cases := map[string]string{
		"stale defaults config (unknown top-level)": `{"defaults":{"reduction":"bkz"}}`,
		"unknown nested field":                      `{"curves":{"SECP256K1":{"reduction":"bkz","reduction_params":{"block_size":20},"bogus":1,"algos":{}}}}`,
		"unknown curve":                             `{"curves":{"NOTACURVE":{"reduction":"bkz","reduction_params":{"block_size":20},"algos":{}}}}`,
		"unknown algo":                              `{"curves":{"SECP256K1":{"reduction":"bkz","reduction_params":{"block_size":20},"algos":{"NOTANALGO":{}}}}}`,
		"eddsa under weierstrass":                   `{"curves":{"SECP256K1":{"reduction":"bkz","reduction_params":{"block_size":20},"algos":{"EDDSA":{}}}}}`,
		"ecdsa under edwards":                       `{"curves":{"EDWARDS25519":{"reduction":"bkz","reduction_params":{"block_size":20},"algos":{"ECDSA":{}}}}}`,
		"normalized under eddsa":                    `{"curves":{"EDWARDS25519":{"reduction":"bkz","reduction_params":{"block_size":20},"algos":{"EDDSA":{"end":{"zero_prefix_normalized":{"bias_loss":2.0,"min_bias":6}}}}}}}`,
		"unknown end class (typo)":                  `{"curves":{"SECP256K1":{"reduction":"bkz","reduction_params":{"block_size":20},"algos":{"ECDSA":{"end":{"zero_preffix":{"bias_loss":2.0,"min_bias":6}}}}}}}`,
		"missing bias_loss":                         `{"curves":{"SECP256K1":{"reduction":"bkz","reduction_params":{"block_size":20},"algos":{"ECDSA":{"end":{"zero_prefix":{"min_bias":6}}}}}}}`,
		"pole explodes (bias_loss>=min_bias)":       `{"curves":{"SECP256K1":{"reduction":"bkz","reduction_params":{"block_size":20},"algos":{"ECDSA":{"end":{"zero_prefix":{"bias_loss":6.0,"min_bias":5}}}}}}}`,
		"below 4-bit floor":                         `{"curves":{"SECP256K1":{"reduction":"bkz","reduction_params":{"block_size":20},"algos":{"ECDSA":{"end":{"zero_prefix":{"bias_loss":1.0,"min_bias":3}}}}}}}`,
		"bkz missing block_size":                    `{"curves":{"SECP256K1":{"reduction":"bkz","reduction_params":{},"algos":{}}}}`,
		"offset step 0":                             `{"curves":{"SECP256K1":{"reduction":"bkz","reduction_params":{"block_size":20},"algos":{"ECDSA":{"offset":{"step":0,"zero":{"bias_loss":4.0,"min_bias":16}}}}}}}`,
	}
	for name, body := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := LoadBytes([]byte(body)); err == nil {
				t.Errorf("expected error for %s, got nil", name)
			}
		})
	}
}

func TestEmptyConfigIsValid(t *testing.T) {
	if _, err := LoadBytes([]byte(`{"curves":{}}`)); err != nil {
		t.Errorf("empty curves must be valid (schedules nothing): %v", err)
	}
	if _, err := LoadBytes([]byte(`{"curves":{"SECP256K1":{"reduction":"bkz","reduction_params":{"block_size":20},"algos":{"ECDSA":{}}}}}`)); err != nil {
		t.Errorf("empty algo block must be valid (schedules nothing): %v", err)
	}
}

func TestFeasibleSchedulesAtBreakover(t *testing.T) {
	c := testConfig(t)
	got, err := c.Feasible(CurveCode["SECP256K1"], ecdsa(), false, 0, 64)
	if err != nil {
		t.Fatal(err)
	}
	find := func(bt, bp int16, size int) *Scheduled {
		for i := range got {
			if s := &got[i]; s.BiasType == bt && s.BiasPosition == bp && s.BiasSize == size {
				return s
			}
		}
		return nil
	}
	s6 := find(BiasTypeZeroCode, BiasPositionPrefixCode, 6)
	if s6 == nil {
		t.Fatal("zero-prefix bias 6 not scheduled at count 64")
	}
	if s6.SignatureCount != 64 {
		t.Errorf("bias 6 scheduled at %d, want 64 (its breakover)", s6.SignatureCount)
	}
	if !s6.EliminateAlpha {
		t.Error("end cell must eliminate alpha")
	}
	if s7 := find(BiasTypeZeroCode, BiasPositionPrefixCode, 7); s7 == nil {
		t.Fatal("zero-prefix bias 7 not scheduled at count 64")
	} else if s7.SignatureCount != 52 {
		t.Errorf("bias 7 scheduled at %d, want 52 (its breakover, not Ceff 64)", s7.SignatureCount)
	}
	if find(BiasTypeZeroCode, BiasPositionPrefixCode, 5) != nil {
		t.Error("bias 5 (breakover 86) must not be feasible at count 64")
	}
}

func TestFeasibleCollapsesToOneCellPerBreakover(t *testing.T) {
	c := testConfig(t)
	got, err := c.Feasible(CurveCode["SECP256K1"], ecdsa(), false, 0, 128)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) == 0 {
		t.Fatal("no cells emitted")
	}
	type key struct{ bt, bp int16 }
	seen := map[key]map[int]int{}
	for _, s := range got {
		k := key{s.BiasType, s.BiasPosition}
		if seen[k] == nil {
			seen[k] = map[int]int{}
		}
		if prev, dup := seen[k][s.SignatureCount]; dup {
			t.Errorf("collapse violated: (type %d pos %d) has bias %d and %d both at signature_count %d",
				s.BiasType, s.BiasPosition, prev, s.BiasSize, s.SignatureCount)
		}
		seen[k][s.SignatureCount] = s.BiasSize
	}
}

func TestFeasibleWatermarkExcludesAlreadyScheduled(t *testing.T) {
	c := testConfig(t)
	got, err := c.Feasible(CurveCode["SECP256K1"], ecdsa(), false, 64, 70)
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range got {
		if s.SignatureCount <= 64 || s.SignatureCount > 70 {
			t.Errorf("cell (type %d pos %d bias %d) at signature_count %d outside (64,70]",
				s.BiasType, s.BiasPosition, s.BiasSize, s.SignatureCount)
		}
		if s.BiasType == BiasTypeZeroCode &&
			(s.BiasPosition == BiasPositionPrefixCode || s.BiasPosition == BiasPositionSuffixCode) {
			t.Errorf("zero-end bias %d (breakover ≤64 or ≥86) must not fire in (64,70]", s.BiasSize)
		}
	}
	var foundCommon bool
	for _, s := range got {
		if s.BiasType == BiasTypeCommonCode && s.BiasPosition == BiasPositionPrefixCode &&
			s.BiasSize == 6 && s.SignatureCount == 65 {
			foundCommon = true
		}
	}
	if !foundCommon {
		t.Error("common-prefix bias 6 (breakover 65) must be newly feasible in (64,70]")
	}
}

func TestFeasibleNoOffsetBlockHasNoOffsets(t *testing.T) {
	c := testConfig(t)
	got, err := c.Feasible(CurveCode["SECP384R1"], ecdsa(), false, 0, 400)
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range got {
		if int(s.BiasPosition) > PositionOffsetBase {
			t.Errorf("secp384r1 has no offset block but scheduled position %d", s.BiasPosition)
		}
	}
}

func TestFeasibleNormalizedSourceUsesNormFloor(t *testing.T) {
	c := testConfig(t)
	got, err := c.Feasible(CurveCode["SECP256K1"], ecdsa(), true, 0, 86)
	if err != nil {
		t.Fatal(err)
	}
	minZeroPrefix := 1 << 30
	sawNormalized := false
	for _, s := range got {
		if s.BiasType == BiasTypeZeroCode && s.BiasPosition == BiasPositionPrefixCode {
			if s.BiasSize < minZeroPrefix {
				minZeroPrefix = s.BiasSize
			}
			if !s.Normalized {
				t.Error("zero end for a normalized source must carry normalized=true")
			}
			sawNormalized = true
		}
	}
	if !sawNormalized {
		t.Fatal("no zero-prefix cells scheduled")
	}
	if minZeroPrefix != 6 {
		t.Errorf("smallest normalized zero-prefix bias = %d, want 6 (norm floor)", minZeroPrefix)
	}
}

func TestResolvePerAlgoDistinctLoss(t *testing.T) {
	c, err := LoadBytes([]byte(`{"curves":{"SECP256K1":{"reduction":"bkz","reduction_params":{"block_size":20},"algos":{
	  "ECDSA":{"end":{"zero_prefix":{"bias_loss":2.0,"min_bias":6}}},
	  "SCHNORR":{"end":{"zero_prefix":{"bias_loss":3.0,"min_bias":6}}}
	}}}}`))
	if err != nil {
		t.Fatal(err)
	}
	rcE, err := c.Resolve(CurveCode["SECP256K1"], AlgoCode["ECDSA"])
	if err != nil {
		t.Fatal(err)
	}
	rcS, err := c.Resolve(CurveCode["SECP256K1"], AlgoCode["SCHNORR"])
	if err != nil {
		t.Fatal(err)
	}
	le, oke := rcE.ClassLoss(BiasTypeZeroCode, "prefix", false)
	ls, oks := rcS.ClassLoss(BiasTypeZeroCode, "prefix", false)
	if !oke || !oks {
		t.Fatalf("both algos must carry zero_prefix (ecdsa=%t schnorr=%t)", oke, oks)
	}
	if le != 2.0 || ls != 3.0 {
		t.Errorf("per-algo bias_loss: ECDSA=%g (want 2) SCHNORR=%g (want 3)", le, ls)
	}
}

func TestFeasibleAbsentPairSchedulesNothing(t *testing.T) {
	c := testConfig(t)
	if got, err := c.Feasible(CurveCode["SECP384R1"], AlgoCode["SCHNORR"], false, 0, 400); err != nil {
		t.Fatal(err)
	} else if len(got) != 0 {
		t.Errorf("absent algo must schedule nothing, got %d cells", len(got))
	}
	if got, err := c.Feasible(CurveCode["SECP256R1"], AlgoCode["ECDSA"], false, 0, 400); err != nil {
		t.Fatal(err)
	} else if len(got) != 0 {
		t.Errorf("absent curve must schedule nothing, got %d cells", len(got))
	}
}

func TestFeasibleAbsentClassSchedulesOnlyPresent(t *testing.T) {
	c, err := LoadBytes([]byte(`{"curves":{"SECP256K1":{"reduction":"bkz","reduction_params":{"block_size":20},"algos":{
	  "ECDSA":{"end":{"zero_suffix":{"bias_loss":2.0,"min_bias":6}}}
	}}}}`))
	if err != nil {
		t.Fatal(err)
	}
	got, err := c.Feasible(CurveCode["SECP256K1"], ecdsa(), false, 0, 256)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) == 0 {
		t.Fatal("expected zero-suffix cells")
	}
	for _, s := range got {
		if !(s.BiasType == BiasTypeZeroCode && s.BiasPosition == BiasPositionSuffixCode) {
			t.Errorf("only zero_suffix configured, but scheduled type=%d pos=%d bias=%d", s.BiasType, s.BiasPosition, s.BiasSize)
		}
	}
}

func TestShippedConfigFileParses(t *testing.T) {
	if _, err := os.Stat(shippedConfigPath(t)); err != nil {
		t.Fatalf("config/attack-params.json missing: %v", err)
	}
	_ = loadShipped(t)
}
