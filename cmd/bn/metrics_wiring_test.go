package main

import (
	"runtime/debug"
	"testing"
)

func TestResolveBuildRevisionPrefersLinkerVersion(t *testing.T) {
	info := &debug.BuildInfo{
		Settings: []debug.BuildSetting{{Key: "vcs.revision", Value: "deadbeef"}},
	}
	got := resolveBuildRevision("abc1234", info)
	if got != "abc1234" {
		t.Errorf("resolveBuildRevision(linker=%q) = %q, want the linker value", "abc1234", got)
	}
}

func TestResolveBuildRevisionFallsBackToVCS(t *testing.T) {
	info := &debug.BuildInfo{
		Settings: []debug.BuildSetting{{Key: "vcs.revision", Value: "deadbeef"}},
	}
	got := resolveBuildRevision("", info)
	if got != "deadbeef" {
		t.Errorf("resolveBuildRevision(linker=\"\") = %q, want the vcs.revision fallback %q", got, "deadbeef")
	}
}

func TestResolveBuildRevisionEmptyWhenNoSource(t *testing.T) {
	if got := resolveBuildRevision("", nil); got != "" {
		t.Errorf("resolveBuildRevision(linker=\"\", info=nil) = %q, want \"\"", got)
	}
	noVCS := &debug.BuildInfo{Settings: []debug.BuildSetting{{Key: "GOARCH", Value: "amd64"}}}
	if got := resolveBuildRevision("", noVCS); got != "" {
		t.Errorf("resolveBuildRevision with no vcs.revision = %q, want \"\"", got)
	}
}

func TestBuildRevisionReadsLinkerSymbol(t *testing.T) {
	orig := version
	t.Cleanup(func() { version = orig })
	version = "linked99"
	if got := buildRevision(); got != "linked99" {
		t.Errorf("buildRevision() = %q, want the injected main.version %q", got, "linked99")
	}
}
