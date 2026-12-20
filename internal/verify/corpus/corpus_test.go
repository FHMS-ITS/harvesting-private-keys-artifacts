package corpus

import (
	"os"
	"path/filepath"
	"testing"

	v1 "bn/schemas/gen/go/biased_nonces/v1"
)

func committedSynth(t *testing.T) string {
	t.Helper()
	abs, err := filepath.Abs("testdata/synth")
	if err != nil {
		t.Fatalf("abs: %v", err)
	}
	return abs
}

func TestLoadDirReadsTheCommittedSynthCorpus(t *testing.T) {
	cases, err := LoadDir(committedSynth(t))
	if err != nil {
		t.Fatalf("LoadDir: %v", err)
	}
	if got, want := len(cases), 141; got != want {
		t.Fatalf("synth corpus has %d cases, want %d", got, want)
	}
}

func TestLoadedCaseHasParseableProtoFields(t *testing.T) {
	cases, err := LoadDir(committedSynth(t))
	if err != nil {
		t.Fatalf("LoadDir: %v", err)
	}
	c := cases[0]
	if c.GetId() == "" {
		t.Fatalf("case[0] id empty")
	}
	if c.GetBundle() == nil {
		t.Fatalf("case[0] bundle nil")
	}
	if c.GetBundle().GetCurve() == v1.Curve_CURVE_UNSPECIFIED {
		t.Fatalf("case[0] curve unspecified")
	}
	if c.GetExpected() == nil {
		t.Fatalf("case[0] expected nil")
	}
	if c.GetOrigin() != v1.Origin_ORIGIN_SYNTHESISED {
		t.Fatalf("case[0] origin = %v, want SYNTHESISED", c.GetOrigin())
	}
}

func TestSuccessCasesAllHaveBrokenHnpExpectedState(t *testing.T) {
	cases, err := LoadDir(committedSynth(t))
	if err != nil {
		t.Fatalf("LoadDir: %v", err)
	}
	found := 0
	for _, c := range cases {
		if c.GetTags()["scenario"] != "success" {
			continue
		}
		found++
		if c.GetExpected().GetTerminalState() != v1.KeyState_KEY_STATE_BROKEN_HNP {
			t.Errorf("success case %s terminal=%v, want BROKEN_HNP",
				c.GetId(), c.GetExpected().GetTerminalState())
		}
		if len(c.GetExpected().GetRecoveredPrivateKey()) == 0 {
			t.Errorf("success case %s has empty recovered key", c.GetId())
		}
	}
	if found == 0 {
		t.Fatal("no success cases found")
	}
}

func TestLoadDirRejectsEmptyDirectory(t *testing.T) {
	dir := t.TempDir()
	if _, err := LoadDir(dir); err == nil {
		t.Fatal("LoadDir on empty dir returned nil, want error")
	}
}

func TestLoadFileSurfacesMalformedJson(t *testing.T) {
	dir := t.TempDir()
	bad := filepath.Join(dir, "bad.jsonl")
	if err := os.WriteFile(bad, []byte("{not valid json}\n"), 0o600); err != nil {
		t.Fatalf("seed bad file: %v", err)
	}
	if _, err := LoadFile(bad); err == nil {
		t.Fatal("LoadFile on malformed jsonl returned nil error")
	}
}
