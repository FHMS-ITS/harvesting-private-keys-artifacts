package main

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"

	"github.com/vmihailenco/msgpack/v5"

	"bn/internal/skipset"
)

func writeSkipFixture(t *testing.T, dir string) (string, [16]byte) {
	t.Helper()
	q := bytes.Repeat([]byte{0xaa}, 33)
	r := bytes.Repeat([]byte{0x01}, 32)
	h := bytes.Repeat([]byte{0x11}, 32)
	record := map[string]interface{}{
		"Q":   q,
		"sig": []interface{}{map[string]interface{}{"r": r, "s": []byte("s"), "h": h}},
	}
	var buf bytes.Buffer
	if err := msgpack.NewEncoder(&buf).Encode(record); err != nil {
		t.Fatalf("encode fixture: %v", err)
	}
	p := filepath.Join(dir, "ecdsa_secp256k1_bitcoin.msgpack")
	if err := os.WriteFile(p, buf.Bytes(), 0o644); err != nil {
		t.Fatalf("write fixture: %v", err)
	}
	id, err := skipset.IdentityHash(q, r, h)
	if err != nil {
		t.Fatalf("IdentityHash: %v", err)
	}
	return p, id
}

func TestBuildSkipSetCmdHappyPath(t *testing.T) {
	dir := t.TempDir()
	from, wantID := writeSkipFixture(t, dir)
	out := filepath.Join(dir, "bitcoin.skipset")

	cmd := buildSkipSetCmd()
	cmd.SetArgs([]string{"--from", from, "--curve", "secp256k1", "--out", out})
	if err := cmd.Execute(); err != nil {
		t.Fatalf("build-skip-set: %v", err)
	}

	f, err := os.Open(out)
	if err != nil {
		t.Fatalf("open set-file: %v", err)
	}
	defer f.Close()
	ids, err := skipset.ReadSet(f)
	if err != nil {
		t.Fatalf("ReadSet: %v", err)
	}
	if len(ids) != 1 || ids[0] != wantID {
		t.Fatalf("set = %x, want [%x]", ids, wantID)
	}
}

func TestBuildSkipSetCmdRequiresFlags(t *testing.T) {
	dir := t.TempDir()
	from, _ := writeSkipFixture(t, dir)

	t.Run("missing --from", func(t *testing.T) {
		cmd := buildSkipSetCmd()
		cmd.SetArgs([]string{"--curve", "secp256k1", "--out", filepath.Join(dir, "x.skipset")})
		if err := cmd.Execute(); err == nil {
			t.Fatal("expected error with no --from")
		}
	})
	t.Run("missing --out", func(t *testing.T) {
		cmd := buildSkipSetCmd()
		cmd.SetArgs([]string{"--from", from, "--curve", "secp256k1"})
		if err := cmd.Execute(); err == nil {
			t.Fatal("expected error with no --out")
		}
	})
}
