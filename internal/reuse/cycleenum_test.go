package reuse

import (
	"testing"

	"bn/internal/pgstore"
	"bn/internal/testsig"
	v1 "bn/schemas/gen/go/biased_nonces/v1"
)

func enumMember(t *testing.T, keyID int64, d, k, h int64) pgstore.ReuseMember {
	ks := testsig.ECDSANonceKey(t, d, k, h)
	return pgstore.ReuseMember{
		Curve: int16(v1.Curve_CURVE_SECP256K1), Algo: int16(v1.Algo_ALGO_ECDSA),
		R: ks.Sig.R, S: ks.Sig.S, MsgHash: ks.Sig.MsgHash, KeyID: keyID, Pubkey: ks.Pubkey, Source: "bitcoin",
	}
}

func collectCycles(members []pgstore.ReuseMember, maxLen int) []int {
	idxs := make([]int, len(members))
	for i := range members {
		idxs[i] = i
	}
	var lens []int
	enumerateSimpleCycles(idxs, members, map[string]bool{}, maxLen, nil, func(cycle []int) bool {
		lens = append(lens, len(cycle))
		return false
	})
	return lens
}

func TestEnumerateSingleFourCycle(t *testing.T) {
	members := []pgstore.ReuseMember{
		enumMember(t, 1, 0xAAAA, 11, 1001),
		enumMember(t, 1, 0xAAAA, 22, 1002),
		enumMember(t, 2, 0xBBBB, 11, 1003),
		enumMember(t, 2, 0xBBBB, 22, 1004),
	}
	lens := collectCycles(members, 16)
	if len(lens) != 1 || lens[0] != 4 {
		t.Fatalf("want exactly one 4-cycle, got lengths %v", lens)
	}
}

func TestEnumerateNonDecreasingLength(t *testing.T) {
	members := []pgstore.ReuseMember{
		enumMember(t, 1, 0xA, 11, 1),
		enumMember(t, 2, 0xB, 11, 2),
		enumMember(t, 2, 0xB, 22, 3),
		enumMember(t, 3, 0xC, 22, 4),
		enumMember(t, 1, 0xA, 33, 5),
		enumMember(t, 3, 0xC, 33, 6),
	}
	lens := collectCycles(members, 16)
	if len(lens) == 0 {
		t.Fatalf("expected cycles, got none")
	}
	for i := 1; i < len(lens); i++ {
		if lens[i] < lens[i-1] {
			t.Fatalf("lengths not non-decreasing: %v", lens)
		}
	}
	saw6 := false
	for _, l := range lens {
		if l == 6 {
			saw6 = true
		}
	}
	if !saw6 {
		t.Fatalf("expected a 6-cycle among %v", lens)
	}
}

func TestEnumerateEarlyStop(t *testing.T) {
	members := []pgstore.ReuseMember{
		enumMember(t, 1, 0xAAAA, 11, 1001),
		enumMember(t, 1, 0xAAAA, 22, 1002),
		enumMember(t, 2, 0xBBBB, 11, 1003),
		enumMember(t, 2, 0xBBBB, 22, 1004),
	}
	idxs := []int{0, 1, 2, 3}
	calls := 0
	stopped := enumerateSimpleCycles(idxs, members, map[string]bool{}, 16, nil, func(cycle []int) bool {
		calls++
		return true
	})
	if !stopped || calls != 1 {
		t.Fatalf("want stopped=true after 1 call, got stopped=%v calls=%d", stopped, calls)
	}
}

func TestEnumerateBelowGirth(t *testing.T) {
	members := []pgstore.ReuseMember{
		enumMember(t, 1, 0xAAAA, 11, 1001),
		enumMember(t, 1, 0xAAAA, 22, 1002),
		enumMember(t, 2, 0xBBBB, 11, 1003),
		enumMember(t, 2, 0xBBBB, 22, 1004),
	}
	lens := collectCycles(members, 2)
	if len(lens) != 0 {
		t.Fatalf("want no cycles at maxLen=2, got %v", lens)
	}
}
