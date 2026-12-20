package params

import "testing"

func TestCenteringForRule(t *testing.T) {
	offset := int16(PositionOffsetBase + 64)
	cases := []struct {
		name       string
		biasType   int16
		biasPos    int16
		normalized bool
		want       bool
	}{
		{"zero prefix raw centres", BiasTypeZeroCode, BiasPositionPrefixCode, false, true},
		{"zero suffix raw centres", BiasTypeZeroCode, BiasPositionSuffixCode, false, true},
		{"zero prefix normalized does not", BiasTypeZeroCode, BiasPositionPrefixCode, true, false},
		{"common prefix never centres", BiasTypeCommonCode, BiasPositionPrefixCode, false, false},
		{"common suffix never centres", BiasTypeCommonCode, BiasPositionSuffixCode, false, false},
		{"zero offset never centres", BiasTypeZeroCode, offset, false, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := CenteringFor(c.biasType, c.biasPos, c.normalized); got != c.want {
				t.Errorf("CenteringFor(%d,%d,%t)=%t, want %t", c.biasType, c.biasPos, c.normalized, got, c.want)
			}
		})
	}
}

func TestReconcileOrientationForRule(t *testing.T) {
	offset := int16(PositionOffsetBase + 64)
	cases := []struct {
		name             string
		biasType         int16
		biasPos          int16
		sourceNormalized bool
		want             bool
	}{
		{"common prefix normalized source reconciles", BiasTypeCommonCode, BiasPositionPrefixCode, true, true},
		{"common suffix normalized source reconciles", BiasTypeCommonCode, BiasPositionSuffixCode, true, true},
		{"common prefix raw source does not", BiasTypeCommonCode, BiasPositionPrefixCode, false, false},
		{"zero prefix normalized source never reconciles", BiasTypeZeroCode, BiasPositionPrefixCode, true, false},
		{"common offset never reconciles", BiasTypeCommonCode, offset, true, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := ReconcileOrientationFor(c.biasType, c.biasPos, c.sourceNormalized); got != c.want {
				t.Errorf("ReconcileOrientationFor(%d,%d,%t)=%t, want %t", c.biasType, c.biasPos, c.sourceNormalized, got, c.want)
			}
		})
	}
}
