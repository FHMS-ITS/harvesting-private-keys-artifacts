package main

import (
	"bytes"
	"strings"
	"testing"

	"bn/internal/purge"
)

func TestPurgeRejectsUnknownTarget(t *testing.T) {
	cmd := purgeCmd()
	var buf bytes.Buffer
	cmd.SetOut(&buf)
	cmd.SetErr(&buf)
	cmd.SetArgs([]string{"--only", "bogus"})

	err := cmd.Execute()
	if err == nil {
		t.Fatal("expected error for unknown --only target, got nil")
	}
	if !strings.Contains(err.Error(), "unknown purge target") {
		t.Errorf("error %q does not mention the unknown target", err)
	}
}

func TestPurgeRejectsEmptySelectionFlag(t *testing.T) {
	for _, flag := range []string{"--only", "--except"} {
		t.Run(flag, func(t *testing.T) {
			cmd := purgeCmd()
			var buf bytes.Buffer
			cmd.SetOut(&buf)
			cmd.SetErr(&buf)
			cmd.SetArgs([]string{flag, "", "--apply"})

			err := cmd.Execute()
			if err == nil {
				t.Fatalf("expected error for empty %s value, got nil", flag)
			}
			if !strings.Contains(err.Error(), "resolved to no surfaces") {
				t.Errorf("error %q does not flag the empty selection", err)
			}
		})
	}
}

func TestPurgeRejectsOnlyAndExcept(t *testing.T) {
	cmd := purgeCmd()
	var buf bytes.Buffer
	cmd.SetOut(&buf)
	cmd.SetErr(&buf)
	cmd.SetArgs([]string{"--only", "sources", "--except", "keys"})

	err := cmd.Execute()
	if err == nil {
		t.Fatal("expected error when both --only and --except are set, got nil")
	}
	if !strings.Contains(err.Error(), "mutually exclusive") {
		t.Errorf("error %q does not explain the conflict", err)
	}
}

func TestPrintCountsMarksUnselected(t *testing.T) {
	sel, err := purge.ParseSelection([]string{"sources"}, nil)
	if err != nil {
		t.Fatalf("ParseSelection: %v", err)
	}
	var buf bytes.Buffer
	printCounts(&buf, purge.Counts{}, sel, false)

	lineFor := func(label string) string {
		for _, ln := range strings.Split(buf.String(), "\n") {
			if strings.Contains(ln, label) {
				return ln
			}
		}
		return ""
	}

	if sources := lineFor("bn.sources"); sources == "" || strings.Contains(sources, "(skip)") {
		t.Errorf("selected surface line wrongly marked or missing: %q", sources)
	}
	if keys := lineFor("bn.keys"); keys == "" || !strings.Contains(keys, "(skip)") {
		t.Errorf("unselected surface line not marked (skip): %q", keys)
	}
}
