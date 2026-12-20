package params

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"

	"bn/internal/curve"
	"bn/internal/eddsa"
)

type Config struct {
	Curves map[string]curveSpec `json:"curves"`
}

type curveSpec struct {
	Reduction       string              `json:"reduction"`
	ReductionParams json.RawMessage     `json:"reduction_params"`
	Algos           map[string]algoSpec `json:"algos"`
}

type algoSpec struct {
	End    map[string]classSpec `json:"end"`
	Offset *offsetSpec          `json:"offset"`
}

type offsetSpec struct {
	Step   int        `json:"step"`
	Zero   *classSpec `json:"zero"`
	Common *classSpec `json:"common"`
}

type classSpec struct {
	BiasLoss *float64 `json:"bias_loss"`
	MinBias  *int     `json:"min_bias"`
}

var endClassKeys = map[string]biasClassKey{
	"zero_prefix":            {BiasTypeZeroCode, BiasPositionPrefixCode, false},
	"zero_suffix":            {BiasTypeZeroCode, BiasPositionSuffixCode, false},
	"common_prefix":          {BiasTypeCommonCode, BiasPositionPrefixCode, false},
	"common_suffix":          {BiasTypeCommonCode, BiasPositionSuffixCode, false},
	"zero_prefix_normalized": {BiasTypeZeroCode, BiasPositionPrefixCode, true},
	"zero_suffix_normalized": {BiasTypeZeroCode, BiasPositionSuffixCode, true},
}

type biasClassKey struct {
	BiasType     int16
	BiasPosition int16
	Normalized   bool
}

type classLoss struct {
	BiasLoss float64
	MinBias  int
}

type ResolvedCurve struct {
	Nbits           int
	Reduction       string
	ReductionParams json.RawMessage
	End             map[biasClassKey]classLoss
	OffsetStep      int
	OffsetZero      *classLoss
	OffsetCommon    *classLoss
}

func Load(path string) (*Config, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read attack-params config %q: %w", path, err)
	}
	return LoadBytes(b)
}

func LoadBytes(b []byte) (*Config, error) {
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	var c Config
	if err := dec.Decode(&c); err != nil {
		return nil, fmt.Errorf("parse attack-params config: %w", err)
	}
	if err := c.Validate(); err != nil {
		return nil, err
	}
	return &c, nil
}

func (c *Config) Validate() error {
	for cname, cs := range c.Curves {
		code, ok := CurveCode[cname]
		if !ok {
			return fmt.Errorf("curves: unknown curve %q", cname)
		}
		if err := validateReduction(cs.Reduction, cs.ReductionParams); err != nil {
			return fmt.Errorf("curve %s: %w", cname, err)
		}
		nbits, ok := nbitsFor(code)
		if !ok {
			return fmt.Errorf("curve %s: no nbits for code %d", cname, code)
		}
		for aname, as := range cs.Algos {
			acode, ok := AlgoCode[aname]
			if !ok {
				return fmt.Errorf("curve %s: unknown algo %q", cname, aname)
			}
			if err := validatePairing(cname, code, aname, acode); err != nil {
				return err
			}
			for keyName, cspec := range as.End {
				key, ok := endClassKeys[keyName]
				if !ok {
					return fmt.Errorf("curve %s algo %s: unknown end class %q", cname, aname, keyName)
				}
				if isEdwards(code) && key.Normalized {
					return fmt.Errorf("curve %s algo %s: EdDSA is raw-only; normalized class %q is not allowed", cname, aname, keyName)
				}
				loss, err := cspec.resolve(cname, aname, keyName)
				if err != nil {
					return err
				}
				if err := checkClass(cname, aname, keyName, loss, key.BiasType, nbits); err != nil {
					return err
				}
			}
			if err := validateOffset(cname, aname, as.Offset, nbits); err != nil {
				return err
			}
		}
	}
	return nil
}

func validateOffset(cname, aname string, off *offsetSpec, nbits int) error {
	if off == nil {
		return nil
	}
	if off.Step <= 0 {
		return fmt.Errorf("curve %s algo %s offset: step %d must be > 0", cname, aname, off.Step)
	}
	for _, oc := range []struct {
		label    string
		spec     *classSpec
		biasType int16
	}{
		{"offset.zero", off.Zero, BiasTypeZeroCode},
		{"offset.common", off.Common, BiasTypeCommonCode},
	} {
		if oc.spec == nil {
			continue
		}
		loss, err := oc.spec.resolve(cname, aname, oc.label)
		if err != nil {
			return err
		}
		if err := checkClass(cname, aname, oc.label, loss, oc.biasType, nbits); err != nil {
			return err
		}
	}
	return nil
}

func (cs classSpec) resolve(cname, aname, label string) (classLoss, error) {
	if cs.BiasLoss == nil || cs.MinBias == nil {
		return classLoss{}, fmt.Errorf("curve %s algo %s %s: bias_loss and min_bias are both required", cname, aname, label)
	}
	return classLoss{BiasLoss: *cs.BiasLoss, MinBias: *cs.MinBias}, nil
}

func checkClass(cname, aname, label string, loss classLoss, biasType int16, nbits int) error {
	if loss.MinBias < minBiasFloor {
		return fmt.Errorf("curve %s algo %s %s: min_bias %d below the %d-bit recovery floor",
			cname, aname, label, loss.MinBias, minBiasFloor)
	}
	if loss.BiasLoss < 0 || loss.BiasLoss >= float64(loss.MinBias) {
		return fmt.Errorf("curve %s algo %s %s: bias_loss %g must satisfy 0 ≤ bias_loss < min_bias %d (pole)",
			cname, aname, label, loss.BiasLoss, loss.MinBias)
	}
	if cap := CapCount(loss.BiasLoss, nbits, biasType, loss.MinBias); cap > nbits {
		return fmt.Errorf("curve %s algo %s %s: min_bias %d breakover %d exceeds nbits %d",
			cname, aname, label, loss.MinBias, cap, nbits)
	}
	return nil
}

func validatePairing(cname string, code int16, aname string, acode int16) error {
	eddsaCode := AlgoCode["EDDSA"]
	if isEdwards(code) {
		if acode != eddsaCode {
			return fmt.Errorf("curve %s (Edwards) supports only EDDSA, not %s", cname, aname)
		}
		return nil
	}
	if acode == eddsaCode {
		return fmt.Errorf("curve %s (Weierstrass) supports only ECDSA/SCHNORR, not EDDSA", cname)
	}
	return nil
}

func isEdwards(code int16) bool {
	_, ok := eddsa.FromInt(int(code))
	return ok
}

func AlgosForCurve(curveCode int16) []int16 {
	if isEdwards(curveCode) {
		return []int16{AlgoCode["EDDSA"]}
	}
	return []int16{AlgoCode["ECDSA"], AlgoCode["SCHNORR"]}
}

func nbitsFor(code int16) (int, bool) {
	if cu, ok := curve.FromInt(int(code)); ok {
		return cu.Order().BitLen(), true
	}
	if ec, ok := eddsa.FromInt(int(code)); ok {
		return ec.Order().BitLen(), true
	}
	return 0, false
}

func (c *Config) Resolve(curveCode, algoCode int16) (ResolvedCurve, error) {
	nbits, ok := nbitsFor(curveCode)
	if !ok {
		return ResolvedCurve{}, fmt.Errorf("unknown curve code %d", curveCode)
	}
	rc := ResolvedCurve{Nbits: nbits, End: map[biasClassKey]classLoss{}}
	cname := decodeName(curveName, curveCode, "curve")
	cs, ok := c.Curves[cname]
	if !ok {
		return rc, nil
	}
	rc.Reduction = cs.Reduction
	rc.ReductionParams = cs.ReductionParams
	aname := decodeName(algoName, algoCode, "algo")
	as, ok := cs.Algos[aname]
	if !ok {
		return rc, nil
	}
	for keyName, key := range endClassKeys {
		if cspec, ok := as.End[keyName]; ok {
			rc.End[key] = classLoss{BiasLoss: *cspec.BiasLoss, MinBias: *cspec.MinBias}
		}
	}
	if as.Offset != nil {
		rc.OffsetStep = as.Offset.Step
		if z := as.Offset.Zero; z != nil {
			rc.OffsetZero = &classLoss{BiasLoss: *z.BiasLoss, MinBias: *z.MinBias}
		}
		if cm := as.Offset.Common; cm != nil {
			rc.OffsetCommon = &classLoss{BiasLoss: *cm.BiasLoss, MinBias: *cm.MinBias}
		}
	}
	return rc, nil
}

func (rc ResolvedCurve) ClassLoss(biasType int16, position string, sourceNormalized bool) (float64, bool) {
	if position == "offset" {
		switch biasType {
		case BiasTypeZeroCode:
			if rc.OffsetZero != nil {
				return rc.OffsetZero.BiasLoss, true
			}
		case BiasTypeCommonCode:
			if rc.OffsetCommon != nil {
				return rc.OffsetCommon.BiasLoss, true
			}
		}
		return 0, false
	}
	var pos int16
	switch position {
	case "prefix":
		pos = BiasPositionPrefixCode
	case "suffix":
		pos = BiasPositionSuffixCode
	default:
		return 0, false
	}
	normalized := biasType == BiasTypeZeroCode && sourceNormalized
	loss, ok := rc.End[biasClassKey{biasType, pos, normalized}]
	if !ok {
		return 0, false
	}
	return loss.BiasLoss, true
}

func (c *Config) Feasible(curveCode, algoCode int16, sourceNormalized bool, watermark, currentCount int) ([]Scheduled, error) {
	rc, err := c.Resolve(curveCode, algoCode)
	if err != nil {
		return nil, err
	}
	var out []Scheduled
	add := func(biasType, biasPosition int16, normalized bool, loss classLoss) {
		upper := biasSizeUpper(rc.Nbits, loss.MinBias, biasPosition)
		seen := make(map[int]bool)
		for b := loss.MinBias; b <= upper; b++ {
			breakover := CountForBias(loss.BiasLoss, rc.Nbits, biasType, b)
			if seen[breakover] {
				continue
			}
			seen[breakover] = true
			if breakover <= watermark || breakover > currentCount {
				continue
			}
			out = append(out, Scheduled{
				BiasType:        biasType,
				BiasPosition:    biasPosition,
				BiasSize:        b,
				SignatureCount:  breakover,
				Normalized:      normalized,
				Reduction:       rc.Reduction,
				ReductionParams: rc.ReductionParams,
				EliminateAlpha:  EliminateAlphaFor(biasPosition),
			})
		}
	}

	for _, pos := range []int16{BiasPositionPrefixCode, BiasPositionSuffixCode} {
		if loss, ok := rc.End[biasClassKey{BiasTypeZeroCode, pos, sourceNormalized}]; ok {
			add(BiasTypeZeroCode, pos, sourceNormalized, loss)
		}
	}
	for _, pos := range []int16{BiasPositionPrefixCode, BiasPositionSuffixCode} {
		if loss, ok := rc.End[biasClassKey{BiasTypeCommonCode, pos, false}]; ok {
			add(BiasTypeCommonCode, pos, false, loss)
		}
	}
	if rc.OffsetStep > 0 {
		if rc.OffsetZero != nil {
			for o := rc.OffsetStep; o < rc.Nbits-rc.OffsetZero.MinBias; o += rc.OffsetStep {
				add(BiasTypeZeroCode, int16(PositionOffsetBase+o), false, *rc.OffsetZero)
			}
		}
		if rc.OffsetCommon != nil {
			for o := rc.OffsetStep; o < rc.Nbits-rc.OffsetCommon.MinBias; o += rc.OffsetStep {
				add(BiasTypeCommonCode, int16(PositionOffsetBase+o), false, *rc.OffsetCommon)
			}
		}
	}
	return out, nil
}

type Scheduled struct {
	BiasType        int16
	BiasPosition    int16
	BiasSize        int
	SignatureCount  int
	Normalized      bool
	Reduction       string
	ReductionParams json.RawMessage
	EliminateAlpha  bool
}

func CenteringFor(biasType, biasPos int16, rowNormalized bool) bool {
	return biasType == BiasTypeZeroCode &&
		(biasPos == BiasPositionPrefixCode || biasPos == BiasPositionSuffixCode) &&
		!rowNormalized
}

func ReconcileOrientationFor(biasType, biasPos int16, sourceNormalized bool) bool {
	return biasType == BiasTypeCommonCode &&
		(biasPos == BiasPositionPrefixCode || biasPos == BiasPositionSuffixCode) &&
		sourceNormalized
}

func EliminateAlphaFor(biasPosition int16) bool {
	return int(biasPosition) <= PositionOffsetBase
}

const minBiasFloor = 4

func validateReduction(reduction string, raw json.RawMessage) error {
	if !Reductions[reduction] {
		return fmt.Errorf("unknown reduction %q", reduction)
	}
	var p map[string]any
	if err := json.Unmarshal(raw, &p); err != nil {
		return fmt.Errorf("reduction_params is not a JSON object: %w", err)
	}
	if reduction == "bkz" {
		bs, ok := p["block_size"]
		if !ok {
			return fmt.Errorf("bkz reduction_params requires block_size")
		}
		n, ok := bs.(float64)
		if !ok || n <= 0 || n != float64(int(n)) {
			return fmt.Errorf("bkz block_size must be a positive integer, got %v", bs)
		}
	}
	return nil
}
