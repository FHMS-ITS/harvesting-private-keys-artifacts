package backfill

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"testing"

	"bn/internal/skipset"
	v1 "bn/schemas/gen/go/biased_nonces/v1"
)

func rep(b byte, n int) string { return string(bytes.Repeat([]byte{b}, n)) }

func skipRec(qb byte, sigs ...map[string]interface{}) map[string]interface{} {
	return rec(rep(qb, 33), sigs...)
}

func skipSig(rb, hb byte) map[string]interface{} {
	return map[string]interface{}{"r": []byte(rep(rb, 32)), "s": []byte("s"), "h": []byte(rep(hb, 32))}
}

func wantID(t *testing.T, qb, rb, hb byte) [16]byte {
	t.Helper()
	id, err := skipset.IdentityHash([]byte(rep(qb, 33)), []byte(rep(rb, 32)), []byte(rep(hb, 32)))
	if err != nil {
		t.Fatalf("IdentityHash: %v", err)
	}
	return id
}

func writeMsgpack(t *testing.T, dir, name string, records []map[string]interface{}) string {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, marshalRecords(t, records), 0o644); err != nil {
		t.Fatalf("write %s: %v", p, err)
	}
	return p
}

func readBuiltSet(t *testing.T, path string) [][16]byte {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Fatalf("open built set %s: %v", path, err)
	}
	defer f.Close()
	ids, err := skipset.ReadSet(f)
	if err != nil {
		t.Fatalf("ReadSet %s: %v", path, err)
	}
	return ids
}

func TestBuildSkipSetMultiFileUnion(t *testing.T) {
	dir := t.TempDir()
	f1 := writeMsgpack(t, dir, "a.msgpack", []map[string]interface{}{
		skipRec(0xaa, skipSig(0x01, 0x11), skipSig(0x02, 0x22)),
	})
	f2 := writeMsgpack(t, dir, "b.msgpack", []map[string]interface{}{
		skipRec(0xaa, skipSig(0x01, 0x11)),
		skipRec(0xbb, skipSig(0x03, 0x33)),
	})
	out := filepath.Join(dir, "bitcoin.skipset")

	sum, err := BuildSkipSet(context.Background(), SkipSetArgs{
		From:  []string{f1, f2},
		Curve: v1.Curve_CURVE_SECP256K1,
		Out:   out,
	}, discardLog())
	if err != nil {
		t.Fatalf("BuildSkipSet: %v", err)
	}

	if sum.Signatures != 4 {
		t.Errorf("Signatures=%d want 4", sum.Signatures)
	}
	if sum.UniqueSignatures != 3 {
		t.Errorf("UniqueSignatures=%d want 3", sum.UniqueSignatures)
	}
	if sum.FilesRead != 2 {
		t.Errorf("FilesRead=%d want 2", sum.FilesRead)
	}
	if sum.MalformedRecords != 0 {
		t.Errorf("MalformedRecords=%d want 0", sum.MalformedRecords)
	}

	got := readBuiltSet(t, out)
	want := map[[16]byte]bool{
		wantID(t, 0xaa, 0x01, 0x11): true,
		wantID(t, 0xaa, 0x02, 0x22): true,
		wantID(t, 0xbb, 0x03, 0x33): true,
	}
	if len(got) != len(want) {
		t.Fatalf("built set has %d entries, want %d", len(got), len(want))
	}
	for _, id := range got {
		if !want[id] {
			t.Errorf("unexpected identity in set: %x", id)
		}
	}
}

func TestBuildSkipSetToleratesMalformedRecord(t *testing.T) {
	dir := t.TempDir()
	bad := map[string]interface{}{
		"r": []byte(rep(0x09, 32)), "s": []byte("s"), "h": []byte("hh"),
	}
	f := writeMsgpack(t, dir, "c.msgpack", []map[string]interface{}{
		skipRec(0xaa, skipSig(0x01, 0x11)),
		skipRec(0xbb, skipSig(0x02, 0x22), bad),
		skipRec(0xcc, skipSig(0x03, 0x33)),
	})
	out := filepath.Join(dir, "out.skipset")

	sum, err := BuildSkipSet(context.Background(), SkipSetArgs{
		From: []string{f}, Curve: v1.Curve_CURVE_SECP256K1, Out: out,
	}, discardLog())
	if err != nil {
		t.Fatalf("BuildSkipSet must tolerate a malformed record, got: %v", err)
	}
	if sum.MalformedRecords != 1 {
		t.Errorf("MalformedRecords=%d want 1", sum.MalformedRecords)
	}
	if sum.Records != 3 {
		t.Errorf("Records=%d want 3", sum.Records)
	}
	if sum.Signatures != 2 {
		t.Errorf("Signatures=%d want 2", sum.Signatures)
	}
	got := readBuiltSet(t, out)
	want := map[[16]byte]bool{wantID(t, 0xaa, 0x01, 0x11): true, wantID(t, 0xcc, 0x03, 0x33): true}
	if len(got) != len(want) {
		t.Fatalf("built set has %d entries, want %d (malformed record's sigs must not leak)", len(got), len(want))
	}
	for _, id := range got {
		if !want[id] {
			t.Errorf("unexpected identity (malformed record leaked?): %x", id)
		}
	}
}

func TestBuildSkipSetFailsOnZeroValidFromNonEmpty(t *testing.T) {
	dir := t.TempDir()
	badSig := map[string]interface{}{"r": []byte(rep(0x09, 32)), "s": []byte("s"), "h": []byte("hh")}
	f := writeMsgpack(t, dir, "drift.msgpack", []map[string]interface{}{
		skipRec(0xaa, badSig),
		skipRec(0xbb, badSig),
	})
	out := filepath.Join(dir, "drift.skipset")

	_, err := BuildSkipSet(context.Background(), SkipSetArgs{
		From: []string{f}, Curve: v1.Curve_CURVE_SECP256K1, Out: out,
	}, discardLog())
	if err == nil {
		t.Fatal("BuildSkipSet must fail loud when a non-empty corpus yields 0 valid signatures")
	}
	if _, statErr := os.Stat(out); statErr == nil {
		t.Error("no set-file should be written on the drift-guard failure")
	}
}

func TestBuildSkipSetAbortsOnCorruptStream(t *testing.T) {
	dir := t.TempDir()
	full := marshalRecords(t, []map[string]interface{}{skipRec(0xaa, skipSig(0x01, 0x11))})
	p := filepath.Join(dir, "corrupt.msgpack")
	if err := os.WriteFile(p, append(bytes.Clone(full), 0xc1), 0o644); err != nil {
		t.Fatalf("write: %v", err)
	}
	out := filepath.Join(dir, "corrupt.skipset")

	_, err := BuildSkipSet(context.Background(), SkipSetArgs{
		From: []string{p}, Curve: v1.Curve_CURVE_SECP256K1, Out: out,
	}, discardLog())
	if err == nil {
		t.Fatal("BuildSkipSet must abort on a structurally corrupt msgpack stream")
	}
}
