package params

import "fmt"

const PositionOffsetBase = 1000

const (
	BiasTypeZeroCode       int16 = 1
	BiasTypeCommonCode     int16 = 2
	BiasPositionPrefixCode int16 = 1
	BiasPositionSuffixCode int16 = 2
)

var (
	CurveCode = map[string]int16{
		"SECP256K1": 1, "SECP256R1": 2, "SECP384R1": 3, "SECP521R1": 4,
		"BRAINPOOLP256R1": 5, "BRAINPOOLP384R1": 6, "BRAINPOOLP512R1": 7,
		"EDWARDS25519": 8, "EDWARDS448": 9,
	}
	AlgoCode         = map[string]int16{"ECDSA": 1, "SCHNORR": 2, "EDDSA": 3}
	BiasTypeCode     = map[string]int16{"zero": 1, "common": 2}
	BiasPositionCode = map[string]int16{"prefix": 1, "suffix": 2}
	Reductions       = map[string]bool{"flatter": true, "lll": true, "bkz": true}
)

var (
	curveName        = invert(CurveCode)
	algoName         = invert(AlgoCode)
	biasTypeName     = invert(BiasTypeCode)
	biasPositionName = invert(BiasPositionCode)
)

func AlgoName(code int16) (string, bool) {
	name, ok := algoName[code]
	return name, ok
}

func invert(m map[string]int16) map[int16]string {
	out := make(map[int16]string, len(m))
	for name, code := range m {
		out[code] = name
	}
	return out
}

func DecodeBiasPosition(code int16) string {
	if name, ok := biasPositionName[code]; ok {
		return name
	}
	if int(code) > PositionOffsetBase {
		return fmt.Sprintf("offset:%d", int(code)-PositionOffsetBase)
	}
	return fmt.Sprintf("bias_position=%d", code)
}
