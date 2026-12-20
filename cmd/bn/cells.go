package main

import (
	"encoding/json"
	"fmt"

	"github.com/spf13/cobra"

	"bn/internal/experiment"
	"bn/internal/params"
)

type cellFlags struct {
	source, curveStr, algoStr, typeStr string
	position                           string
	offsets                            []int
	offsetStep                         int
	biasStr, countStr                  string
	atBreakover                        bool
	biasLoss                           float64
	reduction, reductionParams         string
}

func buildCellSpec(cmd *cobra.Command, cfg *params.Config, f cellFlags) (experiment.Spec, error) {
	curve, err := parseCurve(f.curveStr)
	if err != nil {
		return experiment.Spec{}, err
	}
	algo, err := parseAlgo(f.algoStr)
	if err != nil {
		return experiment.Spec{}, err
	}
	biasType, err := parseBiasType(f.typeStr)
	if err != nil {
		return experiment.Spec{}, err
	}
	rc, err := cfg.Resolve(int16(curve), int16(algo))
	if err != nil {
		return experiment.Spec{}, err
	}

	var resolvedOffsets []int
	if f.position == "offset" {
		stepGiven := cmd.Flags().Changed("offset-step")
		listGiven := len(f.offsets) > 0
		switch {
		case stepGiven == listGiven:
			return experiment.Spec{}, fmt.Errorf("--position offset requires exactly one of --offset or --offset-step")
		case stepGiven:
			if f.offsetStep < 1 {
				return experiment.Spec{}, fmt.Errorf("--offset-step must be >= 1, got %d", f.offsetStep)
			}
			resolvedOffsets = experiment.EnumerateOffsets(f.offsetStep, rc.Nbits)
		default:
			resolvedOffsets = f.offsets
		}
	} else if len(f.offsets) > 0 || cmd.Flags().Changed("offset-step") {
		return experiment.Spec{}, fmt.Errorf("--offset/--offset-step are only valid with --position offset")
	}

	biases, err := expandRange("bias", f.biasStr)
	if err != nil {
		return experiment.Spec{}, err
	}

	spec := experiment.Spec{
		Source: f.source, Curve: curve, Algo: algo,
		BiasType: biasType, Position: f.position, Offsets: resolvedOffsets, Biases: biases,
	}
	if f.atBreakover {
		if f.countStr != "" {
			return experiment.Spec{}, fmt.Errorf("--count is mutually exclusive with --at-breakover")
		}
		spec.Mode = experiment.CountAtBreakover
		if cmd.Flags().Changed("bias-loss") {
			spec.BiasLossOverride = &f.biasLoss
		}
	} else {
		if f.countStr == "" {
			return experiment.Spec{}, fmt.Errorf("exactly one of --count or --at-breakover is required")
		}
		if cmd.Flags().Changed("bias-loss") {
			return experiment.Spec{}, fmt.Errorf("--bias-loss applies only to --at-breakover")
		}
		counts, err := expandRange("count", f.countStr)
		if err != nil {
			return experiment.Spec{}, err
		}
		spec.Mode = experiment.CountExplicit
		spec.Counts = counts
	}
	if f.reduction != "" || f.reductionParams != "" {
		if f.reductionParams != "" && !json.Valid([]byte(f.reductionParams)) {
			return experiment.Spec{}, fmt.Errorf("--reduction-params is not valid JSON: %q", f.reductionParams)
		}
		spec.Reduction = f.reduction
		spec.ReductionParams = []byte(f.reductionParams)
	}
	return spec, nil
}
