package pgstore_test

import (
	"context"
	"slices"
	"testing"
	"time"

	"bn/internal/pgstore"
)

func truncatePending(t *testing.T) {
	t.Helper()
	if _, err := pool.Exec(context.Background(), "TRUNCATE bn.pending_schedule"); err != nil {
		t.Fatalf("truncate pending_schedule: %v", err)
	}
}

func seedPending(t *testing.T, keyID int64, source string) {
	t.Helper()
	if _, err := pool.Exec(context.Background(),
		`INSERT INTO bn.pending_schedule (key_id, source) VALUES ($1,$2)`, keyID, source); err != nil {
		t.Fatalf("seedPending: %v", err)
	}
}

func claimedKeyIDs(axes []pgstore.ClaimedAxis) []int64 {
	ids := make([]int64, len(axes))
	for i, a := range axes {
		ids[i] = a.KeyID
	}
	slices.Sort(ids)
	return ids
}

func TestClaimScheduleBatchLeasesShardAxes(t *testing.T) {
	truncatePending(t)
	s := newBareStore()
	ctx := context.Background()

	const shard = 5
	for _, kid := range []int64{5, 69, 133} {
		seedPending(t, kid, "s1")
	}

	first, err := s.ClaimScheduleBatch(ctx, shard, 2, 30*time.Second)
	if err != nil {
		t.Fatalf("ClaimScheduleBatch first: %v", err)
	}
	if got := claimedKeyIDs(first); !slices.Equal(got, []int64{5, 69}) {
		t.Fatalf("first claim key_ids = %v, want [5 69] (oldest two of the shard)", got)
	}
	for _, a := range first {
		if a.ClaimID == "" {
			t.Fatalf("claim_id empty for key_id=%d", a.KeyID)
		}
	}

	second, err := s.ClaimScheduleBatch(ctx, shard, 10, 30*time.Second)
	if err != nil {
		t.Fatalf("ClaimScheduleBatch second: %v", err)
	}
	if got := claimedKeyIDs(second); !slices.Equal(got, []int64{133}) {
		t.Fatalf("second claim = %v, want [133] (the two others are leased)", got)
	}

	third, err := s.ClaimScheduleBatch(ctx, shard, 10, 30*time.Second)
	if err != nil {
		t.Fatalf("ClaimScheduleBatch third: %v", err)
	}
	if len(third) != 0 {
		t.Fatalf("third claim = %v, want none (all leased)", claimedKeyIDs(third))
	}

	firstClaimID := map[int64]string{}
	for _, a := range first {
		firstClaimID[a.KeyID] = a.ClaimID
	}
	expired, err := s.ClaimScheduleBatch(ctx, shard, 10, 0)
	if err != nil {
		t.Fatalf("ClaimScheduleBatch expired: %v", err)
	}
	if got := claimedKeyIDs(expired); !slices.Equal(got, []int64{5, 69, 133}) {
		t.Fatalf("expired-lease claim = %v, want all three", got)
	}
	for _, a := range expired {
		if prev, ok := firstClaimID[a.KeyID]; ok && a.ClaimID == prev {
			t.Fatalf("key_id=%d claim_id not rotated on re-claim", a.KeyID)
		}
	}

	other, err := s.ClaimScheduleBatch(ctx, 6, 10, 30*time.Second)
	if err != nil {
		t.Fatalf("ClaimScheduleBatch other shard: %v", err)
	}
	if len(other) != 0 {
		t.Fatalf("shard 6 claim = %v, want none", claimedKeyIDs(other))
	}
}
