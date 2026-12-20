package main

import (
	"io"
	"strings"
	"testing"

	"bn/internal/pgstore"
	"bn/internal/window"
)

func TestTargetEnableRequiresSourceFlag(t *testing.T) {
	cmd := targetSetCmd("enable", true)
	cmd.SetArgs([]string{"--type", "zero", "--position", "prefix"})
	cmd.SetOut(io.Discard)
	cmd.SetErr(io.Discard)

	err := cmd.Execute()
	if err == nil {
		t.Fatal("want error when --source is omitted, got nil")
	}
	if !strings.Contains(err.Error(), "source") {
		t.Fatalf("error %q should name the missing --source flag", err)
	}
}

func TestTargetRejectsPooledSource(t *testing.T) {
	cases := []struct {
		use     string
		enabled bool
		args    []string
	}{
		{"enable", true, []string{"--source", "@pooled", "--type", "zero", "--position", "prefix", "--window-mode", "slide"}},
		{"disable", false, []string{"--source", "@pooled", "--type", "zero", "--position", "prefix"}},
		{"enable", true, []string{"--source", "bitcoin,@pooled", "--type", "zero", "--position", "prefix", "--window-mode", "slide"}},
	}
	for _, c := range cases {
		cmd := targetSetCmd(c.use, c.enabled)
		cmd.SetArgs(c.args)
		cmd.SetOut(io.Discard)
		cmd.SetErr(io.Discard)
		err := cmd.Execute()
		if err == nil {
			t.Fatalf("%s %v: want error, got nil", c.use, c.args)
		}
		if !strings.Contains(err.Error(), "@pooled") {
			t.Fatalf("%s %v: error %q should name @pooled", c.use, c.args, err)
		}
	}
}

func TestSplitTargetList(t *testing.T) {
	cases := []struct {
		in   string
		want []string
	}{
		{"bitcoin,ethereum,dnssec", []string{"bitcoin", "ethereum", "dnssec"}},
		{" bitcoin , ethereum ,bitcoin ", []string{"bitcoin", "ethereum"}},
		{"zero,,common,", []string{"zero", "common"}},
		{"prefix", []string{"prefix"}},
		{"", nil},
		{" , ,", nil},
	}
	for _, c := range cases {
		got := splitTargetList(c.in)
		if len(got) != len(c.want) {
			t.Fatalf("splitTargetList(%q) = %v, want %v", c.in, got, c.want)
		}
		for i := range c.want {
			if got[i] != c.want[i] {
				t.Fatalf("splitTargetList(%q)[%d] = %q, want %q", c.in, i, got[i], c.want[i])
			}
		}
	}
}

func TestResolveWindowPlan(t *testing.T) {
	cases := []struct {
		enabled, modeSet, strideSet bool
		mode                        string
		stride                      int
		want                        pgstore.WindowPlan
		wantErr                     bool
	}{
		{true, true, false, "slide", 0, pgstore.WindowPlan{Mode: window.Slide}, false},
		{true, true, false, "none", 0, pgstore.WindowPlan{Mode: window.None}, false},
		{true, true, false, "tile", 0, pgstore.WindowPlan{Mode: window.Tile}, false},
		{true, true, true, "step", 3, pgstore.WindowPlan{Mode: window.Step, Stride: 3}, false},
		{true, true, false, "step", 0, pgstore.WindowPlan{}, true},
		{true, true, true, "step", 1, pgstore.WindowPlan{}, true},
		{true, true, true, "slide", 2, pgstore.WindowPlan{}, true},
		{true, false, false, "", 0, pgstore.WindowPlan{}, true},
		{true, true, false, "spread", 0, pgstore.WindowPlan{}, true},
		{false, false, false, "", 0, pgstore.WindowPlan{}, false},
		{false, true, false, "slide", 0, pgstore.WindowPlan{}, true},
		{false, false, true, "", 3, pgstore.WindowPlan{}, true},
	}
	for _, c := range cases {
		got, err := resolveWindowPlan(c.enabled, c.modeSet, c.strideSet, c.mode, c.stride)
		if c.wantErr {
			if err == nil {
				t.Fatalf("resolveWindowPlan(%v,%v,%v,%q,%d): want error, got %+v",
					c.enabled, c.modeSet, c.strideSet, c.mode, c.stride, got)
			}
			continue
		}
		if err != nil {
			t.Fatalf("resolveWindowPlan(%v,%v,%v,%q,%d): %v",
				c.enabled, c.modeSet, c.strideSet, c.mode, c.stride, err)
		}
		if got != c.want {
			t.Fatalf("resolveWindowPlan(%v,%v,%v,%q,%d) = %+v, want %+v",
				c.enabled, c.modeSet, c.strideSet, c.mode, c.stride, got, c.want)
		}
	}
}

func TestFormatWindowPlan(t *testing.T) {
	cases := []struct {
		plan pgstore.WindowPlan
		want string
	}{
		{pgstore.WindowPlan{Mode: window.None}, "none"},
		{pgstore.WindowPlan{Mode: window.Slide}, "slide"},
		{pgstore.WindowPlan{Mode: window.Tile}, "tile"},
		{pgstore.WindowPlan{Mode: window.Step, Stride: 3}, "step/stride=3"},
	}
	for _, c := range cases {
		if got := formatWindowPlan(c.plan); got != c.want {
			t.Fatalf("formatWindowPlan(%+v) = %q, want %q", c.plan, got, c.want)
		}
	}
}
