package pgstore

import "testing"

func TestClassifyBias(t *testing.T) {
	tests := []struct {
		name     string
		biasType int16
		biasPos  int16
		want     string
		wantErr  bool
	}{
		{"zero prefix", biasTypeZero, biasPositionPrefix, "zero_prefix", false},
		{"zero suffix", biasTypeZero, biasPositionSuffix, "zero_suffix", false},
		{"common prefix", biasTypeCommon, biasPositionPrefix, "common_prefix", false},
		{"common suffix", biasTypeCommon, biasPositionSuffix, "common_suffix", false},
		{"zero offset, smallest code", biasTypeZero, biasPositionOffsetBase + 1, "zero_offset", false},
		{"zero offset, typical 64", biasTypeZero, biasPositionOffsetBase + 64, "zero_offset", false},
		{"common offset", biasTypeCommon, biasPositionOffsetBase + 64, "common_offset", false},
		{"unknown bias_type", 3, biasPositionPrefix, "", true},
		{"bias_type zero-value", 0, biasPositionPrefix, "", true},
		{"bias_position zero-value", biasTypeZero, 0, "", true},
		{"bias_position between suffix and offset base", biasTypeZero, 500, "", true},
		{"offset base exactly", biasTypeZero, biasPositionOffsetBase, "", true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := classifyBias(tt.biasType, tt.biasPos)
			if tt.wantErr {
				if err == nil {
					t.Fatalf("classifyBias(%d, %d) = %q, want error", tt.biasType, tt.biasPos, got)
				}
				return
			}
			if err != nil {
				t.Fatalf("classifyBias(%d, %d) unexpected error: %v", tt.biasType, tt.biasPos, err)
			}
			if got != tt.want {
				t.Errorf("classifyBias(%d, %d) = %q, want %q", tt.biasType, tt.biasPos, got, tt.want)
			}
		})
	}
}
