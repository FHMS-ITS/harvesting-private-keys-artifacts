package params

import "math"

func CountFloor(biasType int16) int {
	switch biasType {
	case BiasTypeZeroCode:
		return 2
	case BiasTypeCommonCode:
		return 3
	default:
		panic("params.CountFloor: unknown bias_type code")
	}
}

func CountForBias(biasLoss float64, nbits int, biasType int16, biasSize int) int {
	base := int(math.Ceil(float64(nbits) / (float64(biasSize) - biasLoss)))
	if biasType == BiasTypeCommonCode {
		base++
	}
	if floor := CountFloor(biasType); base < floor {
		return floor
	}
	return base
}

func CapCount(biasLoss float64, nbits int, biasType int16, minBias int) int {
	return CountForBias(biasLoss, nbits, biasType, minBias)
}

func biasSizeUpper(nbits, minBias int, biasPosition int16) int {
	var geometryCap int
	if int(biasPosition) > PositionOffsetBase {
		offset := int(biasPosition) - PositionOffsetBase
		geometryCap = nbits - offset - 1
	} else {
		geometryCap = nbits - 2
	}
	if geometryCap < minBias {
		return minBias
	}
	return geometryCap
}
