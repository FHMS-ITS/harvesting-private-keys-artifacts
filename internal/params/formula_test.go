package params

import "testing"

func TestVocabCodesMatchMaps(t *testing.T) {
	if BiasTypeCode["zero"] != BiasTypeZeroCode {
		t.Errorf("zero code: map=%d const=%d", BiasTypeCode["zero"], BiasTypeZeroCode)
	}
	if BiasTypeCode["common"] != BiasTypeCommonCode {
		t.Errorf("common code: map=%d const=%d", BiasTypeCode["common"], BiasTypeCommonCode)
	}
	if BiasPositionCode["prefix"] != BiasPositionPrefixCode {
		t.Errorf("prefix code: map=%d const=%d", BiasPositionCode["prefix"], BiasPositionPrefixCode)
	}
	if BiasPositionCode["suffix"] != BiasPositionSuffixCode {
		t.Errorf("suffix code: map=%d const=%d", BiasPositionCode["suffix"], BiasPositionSuffixCode)
	}
}

func TestCountFloor(t *testing.T) {
	if got := CountFloor(BiasTypeZeroCode); got != 2 {
		t.Errorf("zero floor = %d, want 2", got)
	}
	if got := CountFloor(BiasTypeCommonCode); got != 3 {
		t.Errorf("common floor = %d, want 3", got)
	}
}

func TestCountForBiasGoldenVector(t *testing.T) {
	cases := []struct {
		name           string
		biasLoss       float64
		nbits          int
		biasType       int16
		biasSize, want int
	}{
		{"zero anchor", 2.0, 256, BiasTypeZeroCode, 6, 64},
		{"common +1", 2.0, 256, BiasTypeCommonCode, 6, 65},
		{"zero floor", 0.0, 256, BiasTypeZeroCode, 256, 2},
		{"common floor", 0.0, 256, BiasTypeCommonCode, 256, 3},
		{"ceil boundary", 0.0, 256, BiasTypeZeroCode, 5, 52},
		{"secp521r1", 2.0, 521, BiasTypeZeroCode, 6, 131},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := CountForBias(tc.biasLoss, tc.nbits, tc.biasType, tc.biasSize)
			if got != tc.want {
				t.Errorf("CountForBias(%v,%d,%d,%d) = %d, want %d",
					tc.biasLoss, tc.nbits, tc.biasType, tc.biasSize, got, tc.want)
			}
		})
	}
}

func TestCapCountIsBreakoverOfMinBias(t *testing.T) {
	cap := CapCount(2.0, 256, BiasTypeZeroCode, 6)
	if cap != 64 {
		t.Fatalf("CAP = %d, want 64", cap)
	}
	if cap != CountForBias(2.0, 256, BiasTypeZeroCode, 6) {
		t.Error("CAP must equal CountForBias(minBias)")
	}
	if cap < CountForBias(2.0, 256, BiasTypeZeroCode, 7) {
		t.Error("CAP must dominate larger biases")
	}
}

func TestBiasSizeUpper(t *testing.T) {
	if got := biasSizeUpper(256, 4, PositionOffsetBase+64); got != 191 {
		t.Errorf("offset upper = %d, want 191", got)
	}
	if got := biasSizeUpper(256, 4, BiasPositionPrefixCode); got != 254 {
		t.Errorf("prefix upper = %d, want 254", got)
	}
	if got := biasSizeUpper(256, 300, BiasPositionPrefixCode); got != 300 {
		t.Errorf("clamped upper = %d, want 300", got)
	}
}
