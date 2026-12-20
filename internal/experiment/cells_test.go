package experiment

import (
	"testing"

	"bn/internal/params"
	v1 "bn/schemas/gen/go/biased_nonces/v1"
)

func testRC(t *testing.T) params.ResolvedCurve {
	t.Helper()
	c, err := params.LoadBytes([]byte(`{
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
	    }
	  }
	}`))
	if err != nil {
		t.Fatalf("load test config: %v", err)
	}
	rc, err := c.Resolve(params.CurveCode["SECP256K1"], params.AlgoCode["ECDSA"])
	if err != nil {
		t.Fatalf("resolve secp256k1: %v", err)
	}
	return rc
}

func fptr(f float64) *float64 { return &f }

func TestExpandCommonOffsetAtBreakover(t *testing.T) {
	rc := testRC(t)
	spec := Spec{
		Curve: v1.Curve_CURVE_SECP256K1, Algo: v1.Algo_ALGO_ECDSA, Source: "bitcoin",
		BiasType: params.BiasTypeCommonCode, Position: "offset", Offsets: []int{128},
		Biases: []int{12}, Mode: CountAtBreakover,
	}
	cells, skips, err := Expand(spec, rc, false)
	if err != nil {
		t.Fatal(err)
	}
	if len(skips) != 0 {
		t.Fatalf("unexpected skips: %v", skips)
	}
	if len(cells) != 1 {
		t.Fatalf("got %d cells, want 1", len(cells))
	}
	p := cells[0]
	if p.SignatureCount != 33 {
		t.Errorf("count=%d, want 33", p.SignatureCount)
	}
	if p.BiasPosition != int16(params.PositionOffsetBase+128) {
		t.Errorf("bias_position=%d, want %d", p.BiasPosition, params.PositionOffsetBase+128)
	}
	if p.BiasType != params.BiasTypeCommonCode || p.BiasSize != 12 {
		t.Errorf("bias_type=%d bias_size=%d, want 2/12", p.BiasType, p.BiasSize)
	}
	if p.EliminateAlpha || p.Centering || p.ReconcileOrientation || p.Normalized {
		t.Errorf("offset flags wrong: alpha=%t centering=%t reconcile=%t norm=%t",
			p.EliminateAlpha, p.Centering, p.ReconcileOrientation, p.Normalized)
	}
	if p.Reduction != rc.Reduction || string(p.ReductionParams) != string(rc.ReductionParams) {
		t.Errorf("reduction=%s/%s, want config default %s/%s",
			p.Reduction, p.ReductionParams, rc.Reduction, rc.ReductionParams)
	}
}

func TestExpandZeroPrefixNormalizedSource(t *testing.T) {
	rc := testRC(t)
	spec := Spec{
		BiasType: params.BiasTypeZeroCode, Position: "prefix",
		Biases: []int{6}, Mode: CountAtBreakover,
	}
	cells, _, err := Expand(spec, rc, true)
	if err != nil {
		t.Fatal(err)
	}
	if len(cells) != 1 {
		t.Fatalf("got %d cells, want 1", len(cells))
	}
	p := cells[0]
	if p.SignatureCount != 64 {
		t.Errorf("count=%d, want 64", p.SignatureCount)
	}
	if !p.Normalized {
		t.Error("zero end on normalized source must be Normalized")
	}
	if p.Centering {
		t.Error("normalized zero cell must not center")
	}
	if !p.EliminateAlpha {
		t.Error("end cell must eliminate alpha")
	}
}

func TestExpandZeroPrefixRawCenters(t *testing.T) {
	rc := testRC(t)
	spec := Spec{
		BiasType: params.BiasTypeZeroCode, Position: "prefix",
		Biases: []int{6}, Mode: CountExplicit, Counts: []int{64},
	}
	cells, _, err := Expand(spec, rc, false)
	if err != nil {
		t.Fatal(err)
	}
	p := cells[0]
	if p.Normalized || !p.Centering || !p.EliminateAlpha {
		t.Errorf("raw zero end: norm=%t centering=%t alpha=%t, want false/true/true",
			p.Normalized, p.Centering, p.EliminateAlpha)
	}
	if p.SignatureCount != 64 {
		t.Errorf("count=%d, want explicit 64", p.SignatureCount)
	}
}

func TestExpandCommonPrefixNormalizedReconciles(t *testing.T) {
	rc := testRC(t)
	spec := Spec{
		BiasType: params.BiasTypeCommonCode, Position: "prefix",
		Biases: []int{8}, Mode: CountExplicit, Counts: []int{80},
	}
	cells, _, err := Expand(spec, rc, true)
	if err != nil {
		t.Fatal(err)
	}
	p := cells[0]
	if !p.ReconcileOrientation || p.Centering || p.Normalized || !p.EliminateAlpha {
		t.Errorf("common end on norm source: reconcile=%t centering=%t norm=%t alpha=%t, want true/false/false/true",
			p.ReconcileOrientation, p.Centering, p.Normalized, p.EliminateAlpha)
	}
}

func TestExpandOffsetSweepGeometrySkip(t *testing.T) {
	rc := testRC(t)
	spec := Spec{
		BiasType: params.BiasTypeZeroCode, Position: "offset",
		Offsets: []int{120, 250}, Biases: []int{12}, Mode: CountAtBreakover,
	}
	cells, skips, err := Expand(spec, rc, false)
	if err != nil {
		t.Fatal(err)
	}
	if len(cells) != 1 {
		t.Fatalf("got %d cells, want 1 (offset 250 + bias 12 overflows 256)", len(cells))
	}
	if len(skips) != 1 || skips[0].Reason[:8] != "geometry" {
		t.Fatalf("want 1 geometry skip, got %v", skips)
	}
	if cells[0].SignatureCount != 32 {
		t.Errorf("count=%d, want 32", cells[0].SignatureCount)
	}
}

func TestExpandAtBreakoverPoleSkip(t *testing.T) {
	rc := testRC(t)
	mixed := Spec{
		BiasType: params.BiasTypeZeroCode, Position: "offset", Offsets: []int{8},
		Biases: []int{3, 12}, Mode: CountAtBreakover,
	}
	cells, skips, err := Expand(mixed, rc, false)
	if err != nil {
		t.Fatal(err)
	}
	if len(cells) != 1 || len(skips) != 1 || skips[0].Reason[:4] != "pole" {
		t.Fatalf("want 1 cell + 1 pole skip, got %d cells %v", len(cells), skips)
	}
	allPole := Spec{
		BiasType: params.BiasTypeZeroCode, Position: "offset", Offsets: []int{8},
		Biases: []int{3}, Mode: CountAtBreakover,
	}
	if _, _, err := Expand(allPole, rc, false); err == nil {
		t.Error("expected error when all candidates pole")
	}
}

func TestExpandBiasLossOverride(t *testing.T) {
	rc := testRC(t)
	spec := Spec{
		BiasType: params.BiasTypeCommonCode, Position: "offset", Offsets: []int{64},
		Biases: []int{12}, Mode: CountAtBreakover, BiasLossOverride: fptr(6.0),
	}
	cells, _, err := Expand(spec, rc, false)
	if err != nil {
		t.Fatal(err)
	}
	if cells[0].SignatureCount != 44 {
		t.Errorf("count=%d, want 44 under bias_loss=6", cells[0].SignatureCount)
	}
}

func TestExpandReductionOverride(t *testing.T) {
	rc := testRC(t)
	spec := Spec{
		BiasType: params.BiasTypeCommonCode, Position: "offset", Offsets: []int{64},
		Biases: []int{12}, Mode: CountAtBreakover,
		Reduction: "flatter", ReductionParams: []byte(`{}`),
	}
	cells, _, err := Expand(spec, rc, false)
	if err != nil {
		t.Fatal(err)
	}
	if cells[0].Reduction != "flatter" || string(cells[0].ReductionParams) != `{}` {
		t.Errorf("reduction=%s/%s, want flatter/{}", cells[0].Reduction, cells[0].ReductionParams)
	}
}

func TestExpandExplicitCountBounds(t *testing.T) {
	rc := testRC(t)
	below := Spec{BiasType: params.BiasTypeCommonCode, Position: "prefix", Biases: []int{8}, Mode: CountExplicit, Counts: []int{2}}
	if _, _, err := Expand(below, rc, false); err == nil {
		t.Error("count 2 below common floor 3 must fail")
	}
	above := Spec{BiasType: params.BiasTypeZeroCode, Position: "prefix", Biases: []int{8}, Mode: CountExplicit, Counts: []int{300}}
	if _, _, err := Expand(above, rc, false); err == nil {
		t.Error("count 300 > nbits 256 must fail")
	}
}

func TestEnumerateOffsets(t *testing.T) {
	if got := EnumerateOffsets(128, 256); len(got) != 1 || got[0] != 128 {
		t.Errorf("EnumerateOffsets(128,256)=%v, want [128]", got)
	}
	got := EnumerateOffsets(8, 256)
	if len(got) != 31 || got[0] != 8 || got[len(got)-1] != 248 {
		t.Errorf("EnumerateOffsets(8,256)=%v (len %d), want 8..248 step 8", got, len(got))
	}
}

func TestSpecValidate(t *testing.T) {
	base := Spec{BiasType: params.BiasTypeZeroCode, Position: "prefix", Biases: []int{8}, Mode: CountExplicit, Counts: []int{64}}
	if err := base.Validate(); err != nil {
		t.Fatalf("base spec should validate: %v", err)
	}
	bad := map[string]Spec{
		"offset without offsets":   {BiasType: 1, Position: "offset", Biases: []int{8}, Mode: CountExplicit, Counts: []int{64}},
		"offset list on prefix":    {BiasType: 1, Position: "prefix", Offsets: []int{8}, Biases: []int{8}, Mode: CountExplicit, Counts: []int{64}},
		"count and at-breakover":   {BiasType: 1, Position: "prefix", Biases: []int{8}, Mode: CountAtBreakover, Counts: []int{64}},
		"explicit needs count":     {BiasType: 1, Position: "prefix", Biases: []int{8}, Mode: CountExplicit},
		"override on explicit":     {BiasType: 1, Position: "prefix", Biases: []int{8}, Mode: CountExplicit, Counts: []int{64}, BiasLossOverride: fptr(2)},
		"reduction without params": {BiasType: 1, Position: "prefix", Biases: []int{8}, Mode: CountExplicit, Counts: []int{64}, Reduction: "bkz"},
		"unknown reduction":        {BiasType: 1, Position: "prefix", Biases: []int{8}, Mode: CountExplicit, Counts: []int{64}, Reduction: "bogus", ReductionParams: []byte(`{}`)},
		"no bias":                  {BiasType: 1, Position: "prefix", Mode: CountExplicit, Counts: []int{64}},
	}
	for name, s := range bad {
		if err := s.Validate(); err == nil {
			t.Errorf("%s: expected validation error", name)
		}
	}
}
