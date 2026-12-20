package pgstore_test

import (
	"context"
	"testing"

	v1 "bn/schemas/gen/go/biased_nonces/v1"
)

func TestTruncateNonceRegistryRequiresRebuild(t *testing.T) {
	reset(t)
	s := newBareStore()
	ctx := context.Background()

	if err := s.BeginRegistrySession(ctx, false, "boot-test"); err != nil {
		t.Fatalf("BeginRegistrySession: %v", err)
	}
	if err := s.ClearRegistryRebuild(ctx); err != nil {
		t.Fatalf("ClearRegistryRebuild: %v", err)
	}
	if err := s.TruncateNonceRegistry(ctx); err != nil {
		t.Fatalf("TruncateNonceRegistry: %v", err)
	}

	st, err := s.RegistryState(ctx)
	if err != nil {
		t.Fatalf("RegistryState: %v", err)
	}
	if !st.NeedsRebuild {
		t.Fatal("needs_rebuild = false after emptying the registry: the next boot would " +
			"consume without ever restoring the wiped owner entries")
	}
}

func TestTruncateNonceRegistryDoesNotClearWhenTheMarkerWriteFails(t *testing.T) {
	reset(t)
	s := newBareStore()
	ctx := context.Background()

	seedSmallNonce(t, int16(v1.Curve_CURVE_SECP256K1), []byte("r-ordering-1"), 1)

	if _, err := pool.Exec(ctx,
		`ALTER TABLE bn.registry_state RENAME TO registry_state_hidden`); err != nil {
		t.Fatalf("hide registry_state table: %v", err)
	}
	t.Cleanup(func() {
		if _, err := pool.Exec(context.Background(),
			`ALTER TABLE bn.registry_state_hidden RENAME TO registry_state`); err != nil {
			t.Errorf("restore registry_state table: %v", err)
		}
	})

	if err := s.TruncateNonceRegistry(ctx); err == nil {
		t.Fatal("TruncateNonceRegistry: expected an error when the marker write fails")
	}

	entry, found, err := testRegistry.Get(int16(v1.Curve_CURVE_SECP256K1), []byte("r-ordering-1"))
	if err != nil {
		t.Fatalf("read point after failed truncate: %v", err)
	}
	if !found || !entry.SmallNonce {
		t.Fatal("registry was cleared even though the marker write failed: DeleteAll ran " +
			"before the marker, so a failure there leaves an empty store under a marker " +
			"that still says no repair is owed — the unrecoverable torn state")
	}
}
