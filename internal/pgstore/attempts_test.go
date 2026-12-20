package pgstore_test

import (
	v1 "bn/schemas/gen/go/biased_nonces/v1"
)

func zeroAttempt(biasSize int, outcome v1.Outcome, wall, completed int64) *v1.AttemptResult {
	return &v1.AttemptResult{
		BiasType:       v1.BiasType_BIAS_TYPE_ZERO,
		BiasPosition:   1,
		BiasSize:       int32(biasSize),
		SignatureCount: 1,
		Normalized:     false,
		Outcome:        outcome,
		WallTimeUs:     wall,
		CompletedAtMs:  completed,
		WindowsTried:   1,
	}
}
