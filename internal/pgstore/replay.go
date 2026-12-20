package pgstore

import (
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strconv"

	v1 "bn/schemas/gen/go/biased_nonces/v1"
)

const replaySchemaVersion = 1

const (
	orientationAsIs    = "as_is"
	orientationNegated = "negated"
)

type RecoveryReplay struct {
	V            int              `json:"v"`
	Class        int16            `json:"class"`
	Curve        int16            `json:"curve"`
	Algo         int16            `json:"algo"`
	Signatures   []ReplaySig      `json:"signatures"`
	WindowOffset *int64           `json:"window_offset,omitempty"`
	Bias         *ReplayBias      `json:"bias,omitempty"`
	Reduction    *ReplayReduction `json:"reduction,omitempty"`
	MatchedParam map[string]any   `json:"matched_param,omitempty"`
}

type ReplaySig struct {
	R           string `json:"r"`
	MsgHash     string `json:"msg_hash"`
	Orientation string `json:"orientation"`
}

type ReplayBias struct {
	BiasType       int16 `json:"bias_type"`
	BiasPosition   int32 `json:"bias_position"`
	BiasSize       int32 `json:"bias_size"`
	SignatureCount int32 `json:"signature_count"`
	Normalized     bool  `json:"normalized"`
}

type ReplayReduction struct {
	Reduction       string          `json:"reduction"`
	ReductionParams json.RawMessage `json:"reduction_params"`
}

func buildHNPReplay(r *v1.AttackJobResult, winning *v1.AttemptResult) ([]byte, error) {
	sigs := make([]ReplaySig, len(r.RecoverySignatures))
	for i, ref := range r.RecoverySignatures {
		orientation := orientationAsIs
		if i < len(r.RecoveryOrientations) && r.RecoveryOrientations[i] {
			orientation = orientationNegated
		}
		sigs[i] = ReplaySig{
			R:           hex.EncodeToString(ref.R),
			MsgHash:     hex.EncodeToString(ref.MsgHash),
			Orientation: orientation,
		}
	}
	offset := int64(winning.GetWinningOffset())
	params := json.RawMessage(r.WinningReductionParams)
	blob := RecoveryReplay{
		V:            replaySchemaVersion,
		Class:        int16(ClassHNP),
		Curve:        int16(r.Curve),
		Algo:         int16(r.Algo),
		Signatures:   sigs,
		WindowOffset: &offset,
		Bias: &ReplayBias{
			BiasType:       int16(winning.BiasType),
			BiasPosition:   winning.BiasPosition,
			BiasSize:       winning.BiasSize,
			SignatureCount: winning.SignatureCount,
			Normalized:     winning.Normalized,
		},
		Reduction: &ReplayReduction{
			Reduction:       r.WinningReduction,
			ReductionParams: params,
		},
	}
	return json.Marshal(blob)
}

func buildDegenerateReplay(class BreakClass, curve v1.Curve, algo v1.Algo, sigs []SignatureRef, matched map[string]any) ([]byte, error) {
	rs := make([]ReplaySig, len(sigs))
	for i, s := range sigs {
		rs[i] = ReplaySig{
			R:           hex.EncodeToString(s.R),
			MsgHash:     hex.EncodeToString(s.MsgHash),
			Orientation: orientationAsIs,
		}
	}
	blob := RecoveryReplay{
		V:            replaySchemaVersion,
		Class:        int16(class),
		Curve:        int16(curve),
		Algo:         int16(algo),
		Signatures:   rs,
		MatchedParam: matched,
	}
	return json.Marshal(blob)
}

func matchedParamFor(class BreakClass) map[string]any {
	switch class {
	case ClassIntraKeyReuse:
		return map[string]any{"intra_key_reuse": true}
	case ClassCrossKeyReuse:
		return map[string]any{"cross_key_reuse": true}
	case ClassKEqualD:
		return map[string]any{"k_eq_d": true}
	case ClassKEqualH:
		return map[string]any{"k_eq_h": true}
	case ClassKEqualQx:
		return map[string]any{"k_eq_qx": true}
	case ClassKEqualQy:
		return map[string]any{"k_eq_qy": true}
	case ClassSmallNonce:
		return map[string]any{"small_nonce": true}
	default:
		panic(fmt.Sprintf("matchedParamFor: no cause marker for break class %d", class))
	}
}

func mustReplay(class BreakClass, curve v1.Curve, algo v1.Algo, sigs []SignatureRef) []byte {
	blob, err := buildDegenerateReplay(class, curve, algo, sigs, matchedParamFor(class))
	if err != nil {
		panic(fmt.Sprintf("marshal degenerate replay (class=%d): %v", class, err))
	}
	return blob
}

func mustSmallPrivatekeyReplay(curve v1.Curve, algo v1.Algo, k uint64) []byte {
	blob, err := buildDegenerateReplay(ClassSmallPrivatekey, curve, algo, nil,
		map[string]any{"small_privatekey": true, "small_scalar": strconv.FormatUint(k, 10)})
	if err != nil {
		panic(fmt.Sprintf("marshal small_privatekey replay: %v", err))
	}
	return blob
}
