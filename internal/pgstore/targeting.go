package pgstore

import (
	"context"
	"fmt"
	"log/slog"
	"slices"
	"sort"
	"strings"

	"bn/internal/outbox"
	"bn/internal/window"
)

const (
	targetBiasTypeZero   = "zero"
	targetBiasTypeCommon = "common"

	targetPositionPrefix = "prefix"
	targetPositionSuffix = "suffix"
	targetPositionOffset = "offset"
)

var (
	TargetingBiasTypes = []string{targetBiasTypeZero, targetBiasTypeCommon}
	TargetingPositions = []string{targetPositionPrefix, targetPositionSuffix, targetPositionOffset}
)

type targetingClassKey struct {
	biasType string
	position string
}

func ParseScheduleClasses(tokens []string) (map[targetingClassKey]bool, error) {
	if len(tokens) == 0 {
		return nil, fmt.Errorf("--class is required: name at least one bias_type-position class "+
			"(bias_type ∈ %v, position ∈ %v), e.g. --class zero-prefix,zero-suffix",
			TargetingBiasTypes, TargetingPositions)
	}
	set := make(map[targetingClassKey]bool, len(tokens))
	for _, tok := range tokens {
		parts := strings.Split(tok, "-")
		if len(parts) != 2 || parts[0] == "" || parts[1] == "" {
			return nil, fmt.Errorf("--class %q: want a single bias_type-position pair, e.g. zero-prefix", tok)
		}
		bt, pos := parts[0], parts[1]
		if !slices.Contains(TargetingBiasTypes, bt) {
			return nil, fmt.Errorf("--class %q: unknown bias_type %q (want one of %v)", tok, bt, TargetingBiasTypes)
		}
		if !slices.Contains(TargetingPositions, pos) {
			return nil, fmt.Errorf("--class %q: unknown position %q (want one of %v)", tok, pos, TargetingPositions)
		}
		set[targetingClassKey{biasType: bt, position: pos}] = true
	}
	return set, nil
}

func enabledClassNames(snap targetingSet, source string) []string {
	seen := map[string]bool{}
	for k := range snap {
		if source != PooledSource && k.source != source {
			continue
		}
		seen[k.biasType+"-"+k.position] = true
	}
	out := make([]string, 0, len(seen))
	for n := range seen {
		out = append(out, n)
	}
	sort.Strings(out)
	return out
}

type targetingKey struct {
	source   string
	biasType string
	position string
}

type targetingSet map[targetingKey]WindowPlan

func (t targetingSet) enabled(source, biasType, position string) bool {
	_, ok := t[targetingKey{source, biasType, position}]
	return ok
}

func (t targetingSet) windowPlan(source, biasType, position string) (WindowPlan, bool) {
	p, ok := t[targetingKey{source, biasType, position}]
	return p, ok
}

func joinPooledMode(plans []WindowPlan) (WindowPlan, bool) {
	if len(plans) == 0 {
		return WindowPlan{}, false
	}
	var join *WindowPlan
	for _, p := range plans {
		if p.Mode == window.None {
			continue
		}
		switch {
		case join == nil:
			p := p
			join = &p
		case join.Mode != p.Mode || join.Stride != p.Stride:
			return WindowPlan{Mode: window.Slide}, true
		}
	}
	if join == nil {
		return WindowPlan{Mode: window.None}, true
	}
	return *join, true
}

func pooledWindowPlan(constituents []string, snap targetingSet, biasType, position string) (WindowPlan, bool) {
	var enabled []WindowPlan
	for _, c := range constituents {
		if p, ok := snap.windowPlan(c, biasType, position); ok {
			enabled = append(enabled, p)
		}
	}
	return joinPooledMode(enabled)
}

func (s *Store) RefreshTargeting(ctx context.Context) error {
	set, err := s.loadTargeting(ctx)
	if err != nil {
		return err
	}
	s.targeting.Store(&set)
	return nil
}

func (s *Store) loadTargeting(ctx context.Context) (targetingSet, error) {
	rows, err := s.pool.Query(ctx,
		`SELECT source, bias_type, position, window_mode, COALESCE(window_stride, 0)
		 FROM bn.attack_targeting WHERE enabled`)
	if err != nil {
		return nil, fmt.Errorf("load attack_targeting: %w", err)
	}
	defer rows.Close()
	set := targetingSet{}
	for rows.Next() {
		var k targetingKey
		var plan WindowPlan
		var mode string
		if err := rows.Scan(&k.source, &k.biasType, &k.position, &mode, &plan.Stride); err != nil {
			return nil, fmt.Errorf("scan attack_targeting row: %w", err)
		}
		plan.Mode = window.Mode(mode)
		set[k] = plan
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate attack_targeting rows: %w", err)
	}
	return set, nil
}

func paramTargetingClass(biasType, biasPosition int16) (string, string, error) {
	var bt string
	switch biasType {
	case biasTypeZero:
		bt = targetBiasTypeZero
	case biasTypeCommon:
		bt = targetBiasTypeCommon
	default:
		return "", "", fmt.Errorf("targeting class: unknown bias_type=%d (expected %d|%d)",
			biasType, biasTypeZero, biasTypeCommon)
	}
	var pos string
	switch {
	case biasPosition == biasPositionPrefix:
		pos = targetPositionPrefix
	case biasPosition == biasPositionSuffix:
		pos = targetPositionSuffix
	case biasPosition > biasPositionOffsetBase:
		pos = targetPositionOffset
	default:
		return "", "", fmt.Errorf("targeting class: unknown bias_position=%d (expected %d|%d|>%d)",
			biasPosition, biasPositionPrefix, biasPositionSuffix, biasPositionOffsetBase)
	}
	return bt, pos, nil
}

func (s *Store) gateTargeting(ctx context.Context, q querier, pubkey []byte, source string, crosses []Cross) ([]Cross, error) {
	snap := s.targetingSnapshot()
	var enabledClass func(biasType, position string) bool
	if source == PooledSource {
		constituents, err := s.pooledConstituentSources(ctx, q, pubkey)
		if err != nil {
			return nil, err
		}
		enabledClass = func(biasType, position string) bool {
			_, ok := pooledWindowPlan(constituents, snap, biasType, position)
			return ok
		}
	} else {
		enabledClass = func(biasType, position string) bool {
			return snap.enabled(source, biasType, position)
		}
	}

	out := make([]Cross, 0, len(crosses))
	for _, c := range crosses {
		keptParams := make([]outbox.Param, 0, len(c.Params))
		keptClasses := make([]string, 0, len(c.BiasClasses))
		for i := range c.Params {
			biasType, position, err := paramTargetingClass(c.Params[i].BiasType, c.Params[i].BiasPosition)
			if err != nil {
				return nil, err
			}
			if enabledClass(biasType, position) {
				keptParams = append(keptParams, c.Params[i])
				keptClasses = append(keptClasses, c.BiasClasses[i])
			}
		}
		if len(keptParams) > 0 {
			c.Params = keptParams
			c.BiasClasses = keptClasses
			out = append(out, c)
		}
	}
	return out, nil
}

func (s *Store) pooledConstituentSources(ctx context.Context, q querier, pubkey []byte) ([]string, error) {
	rows, err := q.Query(ctx,
		`SELECT source FROM bn.keys WHERE pubkey=$1 AND source <> $2`, pubkey, PooledSource)
	if err != nil {
		return nil, fmt.Errorf("read pooled constituent sources: %w", err)
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var src string
		if err := rows.Scan(&src); err != nil {
			return nil, fmt.Errorf("scan pooled constituent source: %w", err)
		}
		out = append(out, src)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate pooled constituent sources: %w", err)
	}
	return out, nil
}

func (s *Store) ListenTargeting(ctx context.Context, log *slog.Logger) (*NotifyDoorbell, error) {
	return s.Listen(ctx, "attack_targeting", log)
}
