package reuse

import (
	"log/slog"

	"bn/internal/pgstore"
)

func AESolveComponent(members []pgstore.ReuseMember, maxComponentNodes int, budget SeedBudget, log *slog.Logger) ([]pgstore.NonceReuseFinding, []pgstore.SharedNonceRecovery, CycleStats, error) {
	return solveComponent(members, maxComponentNodes, budget, log)
}
