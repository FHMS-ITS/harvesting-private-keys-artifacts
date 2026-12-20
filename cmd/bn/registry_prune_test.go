package main

import (
	"bytes"
	"testing"

	"bn/internal/registry"
)

func TestRegistryPruneOwnersCmd(t *testing.T) {
	dir := t.TempDir()
	owned := bytes.Repeat([]byte{0x22}, 32)
	seed := bytes.Repeat([]byte{0x25}, 32)

	rg, err := registry.Open(dir)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	if _, err := rg.GetOrInsert(2, 200, [][]byte{owned}); err != nil {
		t.Fatalf("insert owner: %v", err)
	}
	if err := rg.SeedSmallNonces([]registry.SmallNoncePoint{{Curve: 2, R: seed, K: 7}}); err != nil {
		t.Fatalf("seed: %v", err)
	}
	rg.Close()

	c := registryPruneOwnersCmd()
	c.SetArgs([]string{"--registry-dir", dir, "--curve", "SECP256R1"})
	if err := c.Execute(); err != nil {
		t.Fatalf("dry-run execute: %v", err)
	}
	rg, _ = registry.Open(dir)
	if _, found, _ := rg.Get(2, owned); !found {
		t.Fatal("dry-run must NOT delete the owner point")
	}
	rg.Close()

	c = registryPruneOwnersCmd()
	c.SetArgs([]string{"--registry-dir", dir, "--curve", "SECP256R1", "--apply"})
	if err := c.Execute(); err != nil {
		t.Fatalf("apply execute: %v", err)
	}
	rg, _ = registry.Open(dir)
	defer rg.Close()
	if _, found, _ := rg.Get(2, owned); found {
		t.Fatal("owner point must be pruned after --apply")
	}
	if s, found, _ := rg.Get(2, seed); !found || !s.SmallNonce || s.K != 7 {
		t.Fatalf("small-nonce seed must survive the prune, got found=%v s=%+v", found, s)
	}
}
