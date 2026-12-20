package main

import (
	"path/filepath"
	"testing"
)

func TestProgress_roundTrip(t *testing.T) {
	dir := t.TempDir()

	_, ok, err := LoadProgress(dir)
	if err != nil {
		t.Fatal(err)
	}
	if ok {
		t.Fatal("expected no progress in a fresh dir")
	}

	p := Progress{Version: progressVersion, UpdatedAt: 42}
	p.MarkComplete("a.jsonl", "hashA")
	p.MarkComplete("b.jsonl", "hashB")
	if err := WriteProgress(dir, p); err != nil {
		t.Fatal(err)
	}

	got, ok, err := LoadProgress(dir)
	if err != nil {
		t.Fatal(err)
	}
	if !ok {
		t.Fatal("expected progress after write")
	}
	if !got.IsComplete("a.jsonl", "hashA") || !got.IsComplete("b.jsonl", "hashB") {
		t.Errorf("completed files not preserved: %+v", got)
	}
}

func TestProgress_isCompleteSemantics(t *testing.T) {
	p := Progress{Version: progressVersion}
	p.MarkComplete("f.jsonl", "h1")

	if !p.IsComplete("f.jsonl", "h1") {
		t.Error("matching path+hash should be complete")
	}
	if p.IsComplete("f.jsonl", "DIFFERENT") {
		t.Error("a changed file (different hash) must not count as complete")
	}
	if p.IsComplete("other.jsonl", "h1") {
		t.Error("an unseen path must not count as complete")
	}
}

func TestLoadProgress_corruptErrors(t *testing.T) {
	dir := t.TempDir()
	if err := writeFile(filepath.Join(dir, progressFileName), "{ not json"); err != nil {
		t.Fatal(err)
	}
	if _, _, err := LoadProgress(dir); err == nil {
		t.Fatal("expected error loading corrupt progress.json")
	}
}
