package seed_test

import (
	"os"
	"path/filepath"
	"testing"

	"bn/internal/seed"
)

func TestReadParamsInputFileReturnsBytes(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "cells.jsonl")
	want := oneCell + "\n"
	if err := os.WriteFile(path, []byte(want), 0o644); err != nil {
		t.Fatalf("write fixture: %v", err)
	}

	got, err := seed.ReadParamsInput(path)
	if err != nil {
		t.Fatalf("ReadParamsInput(file): %v", err)
	}
	if string(got) != want {
		t.Fatalf("ReadParamsInput(file) = %q, want %q", got, want)
	}
}

func TestReadParamsInputDirConcatenatesSortedJSONL(t *testing.T) {
	dir := t.TempDir()
	write := func(name, body string) {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body+"\n"), 0o644); err != nil {
			t.Fatalf("write %s: %v", name, err)
		}
	}
	write("b.jsonl", `{"b":2}`)
	write("a.jsonl", `{"a":1}`)
	write("notes.txt", `ignored`)

	got, err := seed.ReadParamsInput(dir)
	if err != nil {
		t.Fatalf("ReadParamsInput(dir): %v", err)
	}
	want := "{\"a\":1}\n{\"b\":2}\n"
	if string(got) != want {
		t.Fatalf("ReadParamsInput(dir) = %q, want %q", got, want)
	}
}

func TestReadParamsInputDirSeparatesFilesLackingTrailingNewline(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "a.jsonl"), []byte(`{"a":1}`), 0o644); err != nil {
		t.Fatalf("write a: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dir, "b.jsonl"), []byte(`{"b":2}`+"\n"), 0o644); err != nil {
		t.Fatalf("write b: %v", err)
	}

	got, err := seed.ReadParamsInput(dir)
	if err != nil {
		t.Fatalf("ReadParamsInput(dir): %v", err)
	}
	want := "{\"a\":1}\n{\"b\":2}\n"
	if string(got) != want {
		t.Fatalf("ReadParamsInput(dir) = %q, want %q (files must not be glued)", got, want)
	}
}

func TestReadParamsInputEmptyDirErrors(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "readme.md"), []byte("no params here"), 0o644); err != nil {
		t.Fatalf("write: %v", err)
	}
	if _, err := seed.ReadParamsInput(dir); err == nil {
		t.Fatalf("ReadParamsInput(dir with no *.jsonl): want error, got nil")
	}
}
