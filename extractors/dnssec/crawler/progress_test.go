package main

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestComputeInputHash_Deterministic(t *testing.T) {
	a, err := ComputeInputHash(bytes.NewReader([]byte("example.com\nexample.org\n")))
	if err != nil {
		t.Fatal(err)
	}
	b, err := ComputeInputHash(bytes.NewReader([]byte("example.com\nexample.org\n")))
	if err != nil {
		t.Fatal(err)
	}
	if a != b {
		t.Fatalf("non-deterministic hash: %s vs %s", a, b)
	}
	if len(a) != 64 {
		t.Fatalf("expected 64-char hex SHA-256, got %d: %s", len(a), a)
	}
	c, err := ComputeInputHash(bytes.NewReader([]byte("example.com\nexample.org\n\nextra\n")))
	if err != nil {
		t.Fatal(err)
	}
	if a == c {
		t.Fatalf("expected different hash for different input")
	}
}

func TestLoadProgress_MissingReturnsNotFound(t *testing.T) {
	dir := t.TempDir()
	_, ok, err := LoadProgress(dir)
	if err != nil {
		t.Fatalf("missing file should not error: %v", err)
	}
	if ok {
		t.Fatalf("expected ok=false for missing progress.json")
	}
}

func TestWriteAndLoadProgress_RoundTrip(t *testing.T) {
	dir := t.TempDir()
	want := Progress{
		Version:   1,
		InputHash: strings.Repeat("a", 64),
		NextLine:  42,
		UpdatedAt: 1234567890,
	}
	if err := WriteProgress(dir, want); err != nil {
		t.Fatal(err)
	}
	got, ok, err := LoadProgress(dir)
	if err != nil {
		t.Fatal(err)
	}
	if !ok {
		t.Fatal("expected ok=true after write")
	}
	if got != want {
		t.Fatalf("got %+v, want %+v", got, want)
	}
}

func TestWriteProgress_IsAtomic(t *testing.T) {
	dir := t.TempDir()
	p := Progress{Version: 1, InputHash: strings.Repeat("b", 64), NextLine: 7}
	if err := WriteProgress(dir, p); err != nil {
		t.Fatal(err)
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if e.Name() != "progress.json" {
			t.Errorf("leftover file: %q (atomic rename should clean up)", e.Name())
		}
	}
}

func TestResumeOrStart_FreshStartReturnsZero(t *testing.T) {
	dir := t.TempDir()
	hash := strings.Repeat("a", 64)
	got, err := ResumeOrStart(dir, hash)
	if err != nil {
		t.Fatal(err)
	}
	if got != 0 {
		t.Fatalf("got %d, want 0 (fresh start)", got)
	}
}

func TestResumeOrStart_MatchingHashReturnsNextLine(t *testing.T) {
	dir := t.TempDir()
	hash := strings.Repeat("a", 64)
	if err := WriteProgress(dir, Progress{Version: 1, InputHash: hash, NextLine: 17}); err != nil {
		t.Fatal(err)
	}
	got, err := ResumeOrStart(dir, hash)
	if err != nil {
		t.Fatal(err)
	}
	if got != 17 {
		t.Fatalf("got %d, want 17", got)
	}
}

func TestResumeOrStart_HashMismatchRefuses(t *testing.T) {
	dir := t.TempDir()
	if err := WriteProgress(dir, Progress{Version: 1, InputHash: strings.Repeat("a", 64), NextLine: 17}); err != nil {
		t.Fatal(err)
	}
	_, err := ResumeOrStart(dir, strings.Repeat("b", 64))
	if err == nil {
		t.Fatal("expected hash-mismatch error, got nil")
	}
	if !strings.Contains(err.Error(), "input_hash") {
		t.Errorf("error should mention input_hash, got: %v", err)
	}
}

func TestLoadProgress_MalformedSurfaces(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "progress.json"), []byte("not-json"), 0o644); err != nil {
		t.Fatal(err)
	}
	_, _, err := LoadProgress(dir)
	if err == nil {
		t.Fatal("expected parse error for malformed file")
	}
	if errors.Is(err, os.ErrNotExist) {
		t.Errorf("parse error should not be ErrNotExist: %v", err)
	}
}
