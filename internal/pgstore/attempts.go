package pgstore

import (
	"context"
	"errors"
	"fmt"

	"github.com/jackc/pgx/v5/pgconn"

	v1 "bn/schemas/gen/go/biased_nonces/v1"
)

func ClassifyWriteError(err error) string {
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return "context_canceled"
	}
	return "insert"
}

func IsTransient(err error) bool {
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) && len(pgErr.Code) >= 2 {
		switch pgErr.Code[:2] {
		case "23", "22", "42", "3D", "3F", "0A":
			return false
		}
	}
	return true
}

func outcomeSmallint(o v1.Outcome) (int16, error) {
	switch o {
	case v1.Outcome_OUTCOME_SUCCESS:
		return 1, nil
	case v1.Outcome_OUTCOME_FAILURE:
		return 2, nil
	case v1.Outcome_OUTCOME_ERROR:
		return 3, nil
	default:
		return 0, fmt.Errorf("pgstore: unsupported outcome %d", o)
	}
}

func biasTypeSmallint(b v1.BiasType) (int16, error) {
	switch b {
	case v1.BiasType_BIAS_TYPE_ZERO:
		return 1, nil
	case v1.BiasType_BIAS_TYPE_COMMON:
		return 2, nil
	default:
		return 0, fmt.Errorf("pgstore: unsupported bias_type %d", b)
	}
}

func curveSmallint(c v1.Curve) (int16, error) {
	switch c {
	case v1.Curve_CURVE_SECP256K1,
		v1.Curve_CURVE_SECP256R1,
		v1.Curve_CURVE_SECP384R1,
		v1.Curve_CURVE_SECP521R1,
		v1.Curve_CURVE_BRAINPOOLP256R1,
		v1.Curve_CURVE_BRAINPOOLP384R1,
		v1.Curve_CURVE_BRAINPOOLP512R1,
		v1.Curve_CURVE_EDWARDS25519,
		v1.Curve_CURVE_EDWARDS448:
		return int16(c), nil
	default:
		return 0, fmt.Errorf("pgstore: unsupported curve %d", c)
	}
}

func algoSmallint(a v1.Algo) (int16, error) {
	switch a {
	case v1.Algo_ALGO_ECDSA, v1.Algo_ALGO_SCHNORR, v1.Algo_ALGO_EDDSA:
		return int16(a), nil
	default:
		return 0, fmt.Errorf("pgstore: unsupported algo %d", a)
	}
}
