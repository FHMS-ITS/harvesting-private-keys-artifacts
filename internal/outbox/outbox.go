package outbox

import (
	"encoding/json"
	"fmt"

	v1 "bn/schemas/gen/go/biased_nonces/v1"
)

type Param struct {
	BiasType             int16
	BiasPosition         int16
	BiasSize             int
	SignatureCount       int
	Normalized           bool
	Reduction            string
	ReductionParams      json.RawMessage
	EliminateAlpha       bool
	Centering            bool
	ReconcileOrientation bool
}

func (p Param) ToProto() (*v1.AttackParam, error) {
	if err := p.validate(); err != nil {
		return nil, err
	}
	return &v1.AttackParam{
		BiasType:             v1.BiasType(p.BiasType),
		BiasPosition:         int32(p.BiasPosition),
		BiasSize:             int32(p.BiasSize),
		SignatureCount:       int32(p.SignatureCount),
		Normalized:           p.Normalized,
		Reduction:            p.Reduction,
		ReductionParams:      string(p.ReductionParams),
		EliminateAlpha:       p.EliminateAlpha,
		Centering:            p.Centering,
		ReconcileOrientation: p.ReconcileOrientation,
	}, nil
}

func (p Param) validate() error {
	switch {
	case p.BiasType != 1 && p.BiasType != 2:
		return fmt.Errorf("bias_type must be 1 (zero) or 2 (common), got %d", p.BiasType)
	case p.BiasPosition != 1 && p.BiasPosition != 2 && p.BiasPosition <= 1000:
		return fmt.Errorf("bias_position must be prefix/suffix or >1000 (offset), got %d", p.BiasPosition)
	case p.BiasSize <= 0:
		return fmt.Errorf("bias_size must be > 0, got %d", p.BiasSize)
	case p.SignatureCount <= 0:
		return fmt.Errorf("signature_count must be > 0, got %d", p.SignatureCount)
	case p.Reduction == "":
		return fmt.Errorf("reduction must be non-empty")
	case len(p.ReductionParams) == 0:
		return fmt.Errorf("reduction_params must be non-empty (use {} for none)")
	}
	return nil
}
