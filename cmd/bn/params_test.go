package main

import (
	"bytes"
	"strings"
	"testing"

	"github.com/spf13/cobra"
)

func paramsGroup(t *testing.T) *cobra.Command {
	t.Helper()
	for _, c := range rootCmd().Commands() {
		if c.Name() == "params" {
			return c
		}
	}
	t.Fatal("params command group not registered")
	return nil
}

func TestParamsSubcommandsRegistered(t *testing.T) {
	have := map[string]bool{}
	for _, c := range paramsGroup(t).Commands() {
		have[c.Name()] = true
	}
	for _, w := range []string{"list", "deactivate", "activate"} {
		if !have[w] {
			t.Errorf("params subcommand %q not registered", w)
		}
	}
}

func TestParamsDeactivateRefusesEmptyFilter(t *testing.T) {
	root := rootCmd()
	var out bytes.Buffer
	root.SetOut(&out)
	root.SetErr(&out)
	root.SetArgs([]string{"params", "deactivate"})
	err := root.Execute()
	if err == nil {
		t.Fatal("deactivate with no filter and no --all should error")
	}
	if !strings.Contains(err.Error(), "--all") {
		t.Errorf("error = %v, want it to mention --all", err)
	}
}

func TestParamsAllConflictsWithFilter(t *testing.T) {
	root := rootCmd()
	var out bytes.Buffer
	root.SetOut(&out)
	root.SetErr(&out)
	root.SetArgs([]string{"params", "deactivate", "--all", "--type=common"})
	err := root.Execute()
	if err == nil || !strings.Contains(err.Error(), "mutually exclusive") {
		t.Fatalf("--all with a filter: err = %v, want a mutual-exclusion error", err)
	}
}

func TestParamsRejectsBadRange(t *testing.T) {
	root := rootCmd()
	var out bytes.Buffer
	root.SetOut(&out)
	root.SetErr(&out)
	root.SetArgs([]string{"params", "deactivate", "--bias=32..16"})
	if err := root.Execute(); err == nil {
		t.Fatal("deactivate with a reversed --bias range should error")
	}
}

func TestParamsActivateHasSupersedeFlag(t *testing.T) {
	for _, c := range paramsGroup(t).Commands() {
		if c.Name() == "activate" {
			if c.Flags().Lookup("supersede") == nil {
				t.Error("activate: --supersede flag not registered")
			}
			return
		}
	}
	t.Fatal("activate subcommand not found")
}
