package trivialbackfill

import (
	"math/big"

	"bn/internal/pgstore"
	"bn/internal/recover"
	"bn/internal/trivialcheck"
)

type check struct {
	class   pgstore.BreakClass
	target  func(trivialcheck.Engine, []byte) (*big.Int, error)
	recover func(trivialcheck.Engine, []byte, recover.Sig) ([]byte, bool, error)
}

var perKeyTargetChecks = []check{
	{pgstore.ClassKEqualD, trivialcheck.Engine.KEqualsDTarget, trivialcheck.Engine.KEqualsD},
	{pgstore.ClassKEqualQx, trivialcheck.Engine.KEqualsQxTarget, trivialcheck.Engine.KEqualsQx},
	{pgstore.ClassKEqualQy, trivialcheck.Engine.KEqualsQyTarget, trivialcheck.Engine.KEqualsQy},
}
