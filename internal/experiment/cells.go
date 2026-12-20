package experiment

import (
	"encoding/json"
	"fmt"

	"bn/internal/outbox"
	"bn/internal/params"
)

type Skip struct {
	Position int16
	Bias     int
	Count    int
	Reason   string
}

func (s Skip) String() string {
	return fmt.Sprintf("bias_position=%d bias=%d count=%d: %s", s.Position, s.Bias, s.Count, s.Reason)
}

func Expand(spec Spec, rc params.ResolvedCurve, sourceNormalized bool) ([]outbox.Param, []Skip, error) {
	if err := spec.Validate(); err != nil {
		return nil, nil, err
	}

	reduction, redParams := spec.Reduction, spec.ReductionParams
	if reduction == "" && len(redParams) == 0 {
		reduction, redParams = rc.Reduction, rc.ReductionParams
	}

	biasLoss, found := classLoss(spec.BiasType, spec.Position, rc, sourceNormalized)
	if spec.BiasLossOverride != nil {
		biasLoss = *spec.BiasLossOverride
	}
	if spec.Mode == CountAtBreakover && spec.BiasLossOverride == nil && !found {
		return nil, nil, fmt.Errorf(
			"no calibrated bias_loss for %s %s %s-%s; pass --bias-loss to probe this uncalibrated cell",
			spec.Curve, spec.Algo, biasTypeLabel(spec.BiasType), spec.Position)
	}

	cellNormalized := spec.BiasType == params.BiasTypeZeroCode && isEnd(spec.Position) && sourceNormalized

	if spec.Mode == CountExplicit {
		floor := params.CountFloor(spec.BiasType)
		for _, cnt := range spec.Counts {
			if cnt < floor {
				return nil, nil, fmt.Errorf("--count %d below the %s information-theoretic floor %d", cnt, biasTypeLabel(spec.BiasType), floor)
			}
			if cnt > rc.Nbits {
				return nil, nil, fmt.Errorf("--count %d exceeds nbits %d (would risk OOM; matches the seed-loader cap)", cnt, rc.Nbits)
			}
		}
	}

	posCodes := positionCodes(spec)
	var (
		out   []outbox.Param
		skips []Skip
	)
	for _, pos := range posCodes {
		offset := 0
		if int(pos) > params.PositionOffsetBase {
			offset = int(pos) - params.PositionOffsetBase
		}
		for _, b := range spec.Biases {
			if !geometryOK(rc.Nbits, pos, offset, b) {
				skips = append(skips, Skip{Position: pos, Bias: b, Reason: "geometry (window does not fit nbits)"})
				continue
			}
			var counts []int
			if spec.Mode == CountAtBreakover {
				if biasLoss >= float64(b) {
					skips = append(skips, Skip{Position: pos, Bias: b, Reason: fmt.Sprintf("pole (bias_loss %g >= bias %d)", biasLoss, b)})
					continue
				}
				cnt := params.CountForBias(biasLoss, rc.Nbits, spec.BiasType, b)
				if cnt > rc.Nbits {
					skips = append(skips, Skip{Position: pos, Bias: b, Count: cnt, Reason: fmt.Sprintf("budget (breakover %d > nbits %d)", cnt, rc.Nbits)})
					continue
				}
				counts = []int{cnt}
			} else {
				counts = spec.Counts
			}
			for _, cnt := range counts {
				out = append(out, outbox.Param{
					BiasType:             spec.BiasType,
					BiasPosition:         pos,
					BiasSize:             b,
					SignatureCount:       cnt,
					Normalized:           cellNormalized,
					Reduction:            reduction,
					ReductionParams:      json.RawMessage(redParams),
					EliminateAlpha:       params.EliminateAlphaFor(pos),
					Centering:            params.CenteringFor(spec.BiasType, pos, cellNormalized),
					ReconcileOrientation: params.ReconcileOrientationFor(spec.BiasType, pos, sourceNormalized),
				})
			}
		}
	}
	if len(out) == 0 {
		return nil, skips, fmt.Errorf("spec expands to no dispatchable cells (%d candidate(s) dropped by geometry/pole/budget)", len(skips))
	}
	return out, skips, nil
}

func positionCodes(spec Spec) []int16 {
	switch spec.Position {
	case "prefix":
		return []int16{params.BiasPositionPrefixCode}
	case "suffix":
		return []int16{params.BiasPositionSuffixCode}
	default:
		out := make([]int16, len(spec.Offsets))
		for i, o := range spec.Offsets {
			out[i] = int16(params.PositionOffsetBase + o)
		}
		return out
	}
}

func classLoss(biasType int16, position string, rc params.ResolvedCurve, sourceNormalized bool) (biasLoss float64, found bool) {
	loss, ok := rc.ClassLoss(biasType, position, sourceNormalized)
	return loss, ok
}

func geometryOK(nbits int, posCode int16, offset, bias int) bool {
	if int(posCode) > params.PositionOffsetBase {
		return offset >= 1 && offset+bias < nbits
	}
	return bias >= 1 && bias <= nbits-2
}
