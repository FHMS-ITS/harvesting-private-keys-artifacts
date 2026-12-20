package params

import (
	"fmt"
	"strings"

	"github.com/google/uuid"
)

type RawFilter struct {
	Curve     string
	Algo      string
	Type      string
	Position  string
	Offset    string
	Bias      string
	Count     string
	Reduction string

	Normalized     *bool
	EliminateAlpha *bool
	Active         *bool

	ID string
}

type Filter struct {
	Curve          *int16
	Algo           *int16
	BiasType       *int16
	Position       *Range
	BiasSize       *Range
	Count          *Range
	Reduction      *string
	Normalized     *bool
	EliminateAlpha *bool
	Active         *bool
	ID             *uuid.UUID
}

func ParseFilter(rf RawFilter) (Filter, error) {
	var f Filter
	if rf.Curve != "" {
		code, ok := CurveCode[strings.ToUpper(rf.Curve)]
		if !ok {
			return Filter{}, fmt.Errorf("unknown curve %q", rf.Curve)
		}
		f.Curve = &code
	}
	if rf.Algo != "" {
		code, ok := AlgoCode[strings.ToUpper(rf.Algo)]
		if !ok {
			return Filter{}, fmt.Errorf("unknown algo %q (want ecdsa|schnorr|eddsa)", rf.Algo)
		}
		f.Algo = &code
	}
	if rf.Type != "" {
		code, ok := BiasTypeCode[strings.ToLower(rf.Type)]
		if !ok {
			return Filter{}, fmt.Errorf("unknown type %q (want zero|common)", rf.Type)
		}
		f.BiasType = &code
	}
	if rf.Reduction != "" {
		red := strings.ToLower(rf.Reduction)
		if !Reductions[red] {
			return Filter{}, fmt.Errorf("unknown reduction %q (want flatter|lll|bkz)", rf.Reduction)
		}
		f.Reduction = &red
	}
	pos, err := resolvePosition(rf.Position, rf.Offset)
	if err != nil {
		return Filter{}, err
	}
	f.Position = pos

	if rf.Bias != "" {
		r, err := ParseRange(rf.Bias)
		if err != nil {
			return Filter{}, fmt.Errorf("--bias: %w", err)
		}
		f.BiasSize = &r
	}
	if rf.Count != "" {
		r, err := ParseRange(rf.Count)
		if err != nil {
			return Filter{}, fmt.Errorf("--count: %w", err)
		}
		f.Count = &r
	}
	if rf.ID != "" {
		u, err := uuid.Parse(rf.ID)
		if err != nil {
			return Filter{}, fmt.Errorf("invalid id %q: %w", rf.ID, err)
		}
		f.ID = &u
	}
	f.Normalized = rf.Normalized
	f.EliminateAlpha = rf.EliminateAlpha
	f.Active = rf.Active
	return f, nil
}

func (f Filter) IsZero() bool {
	return f.Curve == nil && f.Algo == nil && f.BiasType == nil && f.Position == nil &&
		f.BiasSize == nil && f.Count == nil && f.Reduction == nil &&
		f.Normalized == nil && f.EliminateAlpha == nil && f.Active == nil && f.ID == nil
}

func resolvePosition(position, offset string) (*Range, error) {
	if position == "" {
		if offset != "" {
			return nil, fmt.Errorf("--offset requires --position=offset")
		}
		return nil, nil
	}
	switch strings.ToLower(position) {
	case "prefix", "suffix":
		if offset != "" {
			return nil, fmt.Errorf("--offset is only valid with --position=offset, not %s", position)
		}
		c := int(BiasPositionCode[strings.ToLower(position)])
		return &Range{Min: &c, Max: &c}, nil
	case "offset":
		return resolveOffset(offset)
	default:
		return nil, fmt.Errorf("unknown position %q (want prefix|suffix|offset)", position)
	}
}

func resolveOffset(offset string) (*Range, error) {
	floor := PositionOffsetBase + 1
	if offset == "" {
		lo := floor
		return &Range{Min: &lo}, nil
	}
	r, err := ParseRange(offset)
	if err != nil {
		return nil, fmt.Errorf("--offset: %w", err)
	}
	out := &Range{}
	if r.Min != nil {
		lo := PositionOffsetBase + *r.Min
		out.Min = &lo
	} else {
		lo := floor
		out.Min = &lo
	}
	if r.Max != nil {
		hi := PositionOffsetBase + *r.Max
		out.Max = &hi
	}
	return out, nil
}
