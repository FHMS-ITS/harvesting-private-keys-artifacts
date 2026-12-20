package experiment

import (
	"encoding/json"
	"fmt"

	"bn/internal/params"
	v1 "bn/schemas/gen/go/biased_nonces/v1"
)

type CountMode int

const (
	CountExplicit CountMode = iota
	CountAtBreakover
)

type Spec struct {
	Source string
	Curve  v1.Curve
	Algo   v1.Algo

	BiasType int16
	Position string
	Offsets  []int
	Biases   []int

	Mode   CountMode
	Counts []int

	BiasLossOverride *float64

	Reduction       string
	ReductionParams json.RawMessage
}

func isEnd(position string) bool { return position == "prefix" || position == "suffix" }

func biasTypeLabel(code int16) string {
	switch code {
	case params.BiasTypeZeroCode:
		return "zero"
	case params.BiasTypeCommonCode:
		return "common"
	default:
		return fmt.Sprintf("bias_type=%d", code)
	}
}

func (s Spec) Validate() error {
	switch s.BiasType {
	case params.BiasTypeZeroCode, params.BiasTypeCommonCode:
	default:
		return fmt.Errorf("bias_type must be zero or common, got %d", s.BiasType)
	}
	switch s.Position {
	case "prefix", "suffix":
		if len(s.Offsets) != 0 {
			return fmt.Errorf("--offset is only valid with --position offset")
		}
	case "offset":
		if len(s.Offsets) == 0 {
			return fmt.Errorf("--position offset requires --offset or --offset-step")
		}
		for _, o := range s.Offsets {
			if o < 1 {
				return fmt.Errorf("offset must be >= 1, got %d", o)
			}
		}
	default:
		return fmt.Errorf("position must be prefix|suffix|offset, got %q", s.Position)
	}
	if len(s.Biases) == 0 {
		return fmt.Errorf("at least one --bias is required")
	}
	for _, b := range s.Biases {
		if b < 1 {
			return fmt.Errorf("bias must be >= 1, got %d", b)
		}
	}
	switch s.Mode {
	case CountAtBreakover:
		if len(s.Counts) != 0 {
			return fmt.Errorf("--count is mutually exclusive with --at-breakover")
		}
	case CountExplicit:
		if len(s.Counts) == 0 {
			return fmt.Errorf("exactly one of --count or --at-breakover is required")
		}
		if s.BiasLossOverride != nil {
			return fmt.Errorf("--bias-loss applies only to --at-breakover")
		}
		for _, c := range s.Counts {
			if c < 1 {
				return fmt.Errorf("count must be >= 1, got %d", c)
			}
		}
	default:
		return fmt.Errorf("unknown count mode %d", s.Mode)
	}
	hasRed, hasParams := s.Reduction != "", len(s.ReductionParams) != 0
	if hasRed != hasParams {
		return fmt.Errorf("--reduction and --reduction-params must be given together")
	}
	if hasRed && !params.Reductions[s.Reduction] {
		return fmt.Errorf("unknown reduction %q (want flatter|lll|bkz)", s.Reduction)
	}
	return nil
}

func EnumerateOffsets(step, nbits int) []int {
	var out []int
	for o := step; o < nbits; o += step {
		out = append(out, o)
	}
	return out
}
