package reuse

import (
	"bytes"
	"log/slog"
	"math/big"
	"testing"

	"bn/internal/curve"
	"bn/internal/pgstore"
	"bn/internal/testsig"
	v1 "bn/schemas/gen/go/biased_nonces/v1"
)

func ringMember(keyID int64, k testsig.Keyed) pgstore.ReuseMember {
	return pgstore.ReuseMember{
		Curve: int16(v1.Curve_CURVE_SECP256K1), Algo: int16(v1.Algo_ALGO_ECDSA),
		R: k.Sig.R, S: k.Sig.S, MsgHash: k.Sig.MsgHash, KeyID: keyID, Pubkey: k.Pubkey, Source: "bitcoin",
	}
}

func ringFixture(t *testing.T) []pgstore.ReuseMember {
	t.Helper()
	n := curve.Secp256k1.Order()
	negK11 := new(big.Int).Sub(n, big.NewInt(11))
	return []pgstore.ReuseMember{
		ringMember(1, testsig.ECDSANonceKeyBig(t, 0xAAAA, negK11, 1001)),
		ringMember(2, testsig.ECDSANonceKey(t, 0xBBBB, 11, 1002)),
		ringMember(2, testsig.ECDSANonceKey(t, 0xBBBB, 22, 1003)),
		ringMember(3, testsig.ECDSANonceKey(t, 0xCCCC, 22, 1004)),
		ringMember(3, testsig.ECDSANonceKey(t, 0xCCCC, 33, 1005)),
		ringMember(1, testsig.ECDSANonceKey(t, 0xAAAA, 33, 1006)),
	}
}

func TestSignSearchBudgetStuck(t *testing.T) {
	members := ringFixture(t)
	var buf bytes.Buffer
	budget := SeedBudget{MaxCycleEdges: 4, MaxCycles: 1 << 14}
	_, recs, stats, err := CycleDetect(members, 4096, budget, slog.New(slog.NewTextHandler(&buf, nil)))
	if err != nil {
		t.Fatalf("CycleDetect: %v", err)
	}
	if stats.Stuck != 1 || stats.SignRecovered != 0 || len(recs) != 0 {
		t.Fatalf("stuck=%d signRecovered=%d recs=%d, want 1/0/0 (budget < girth ⇒ STUCK, no recovery)",
			stats.Stuck, stats.SignRecovered, len(recs))
	}
	if !bytes.Contains(buf.Bytes(), []byte("STUCK")) {
		t.Fatalf("expected a loud STUCK log, got: %s", buf.String())
	}
}

func TestSignSearchRecoversAtGirth(t *testing.T) {
	members := ringFixture(t)
	budget := SeedBudget{MaxCycleEdges: 6, MaxCycles: 1 << 14}
	_, recs, stats, err := CycleDetect(members, 4096, budget, slog.New(slog.NewTextHandler(&bytes.Buffer{}, nil)))
	if err != nil {
		t.Fatalf("CycleDetect: %v", err)
	}
	if stats.Stuck != 0 || stats.SignRecovered != 1 || len(recs) != 3 {
		t.Fatalf("stuck=%d signRecovered=%d recs=%d, want 0/1/3 (the 6-cycle seeds and levers all keys)",
			stats.Stuck, stats.SignRecovered, len(recs))
	}
}
