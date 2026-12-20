package smallnoncebackfill_test

import (
	"strings"
	"testing"

	"bn/internal/smallnoncebackfill"
	v1 "bn/schemas/gen/go/biased_nonces/v1"
)

func TestTallySummarizeObservedFP(t *testing.T) {
	const (
		secp256k1 = int16(v1.Curve_CURVE_SECP256K1)
		ed25519   = int16(v1.Curve_CURVE_EDWARDS25519)
	)
	ta := smallnoncebackfill.NewTally()
	ta.Record(secp256k1, 1_000_000, 1, 0, 0)
	ta.Record(ed25519, 1_000, 100, 0, 0)
	ta.Record(secp256k1, 0, 1, 1, 1)

	got := ta.Summarize(1e-6, 4.0)
	byCurve := map[int16]smallnoncebackfill.CurveSummary{}
	for _, cs := range got {
		byCurve[cs.Curve] = cs
	}

	sk := byCurve[secp256k1]
	if sk.Probes != 1_000_000 || sk.Hits != 2 || sk.Confirmed != 1 || sk.Breaks != 1 {
		t.Errorf("secp256k1 stats = %+v, want probes=1000000 hits=2 confirmed=1 breaks=1", sk)
	}
	if !approx(sk.ObservedFP, 1e-6) {
		t.Errorf("secp256k1 observed FP = %g, want 1e-6", sk.ObservedFP)
	}
	if sk.High {
		t.Errorf("secp256k1 flagged High at observed 1e-6 vs configured 1e-6 (4x)")
	}

	ed := byCurve[ed25519]
	if !approx(ed.ObservedFP, 0.1) {
		t.Errorf("ed25519 observed FP = %g, want 0.1", ed.ObservedFP)
	}
	if !ed.High {
		t.Errorf("ed25519 NOT flagged High at observed 0.1 vs configured 1e-6")
	}
}

func TestTallySummarizeZeroProbes(t *testing.T) {
	ta := smallnoncebackfill.NewTally()
	ta.Record(int16(v1.Curve_CURVE_SECP256K1), 0, 0, 0, 0)
	got := ta.Summarize(1e-6, 4.0)
	if len(got) != 1 {
		t.Fatalf("Summarize returned %d curves, want 1", len(got))
	}
	if got[0].ObservedFP != 0 || got[0].High {
		t.Errorf("zero-probe curve = %+v, want ObservedFP=0 High=false", got[0])
	}
}

func TestFormatSummary(t *testing.T) {
	name := func(c int16) string { return map[int16]string{1: "secp256k1", 8: "ed25519"}[c] }
	sums := []smallnoncebackfill.CurveSummary{
		{Curve: 1, CurveStats: smallnoncebackfill.CurveStats{Probes: 2_000_000_000, Hits: 2010}, ObservedFP: 1.005e-6, High: false},
		{Curve: 8, CurveStats: smallnoncebackfill.CurveStats{Probes: 1000, Hits: 100}, ObservedFP: 0.1, High: true},
	}
	out := smallnoncebackfill.FormatSummary(sums, 1e-6, name)
	lines := strings.Split(strings.TrimRight(out, "\n"), "\n")
	if len(lines) != 2 {
		t.Fatalf("FormatSummary produced %d lines, want 2:\n%s", len(lines), out)
	}
	if !strings.Contains(lines[0], "curve=secp256k1") || !strings.HasSuffix(lines[0], "OK") {
		t.Errorf("line 0 = %q, want a secp256k1 line ending OK", lines[0])
	}
	if !strings.Contains(lines[1], "curve=ed25519") || !strings.HasSuffix(lines[1], "HIGH") {
		t.Errorf("line 1 = %q, want an ed25519 line ending HIGH", lines[1])
	}
	if !strings.Contains(lines[0], "probes=2000000000") || !strings.Contains(lines[0], "hits=2010") {
		t.Errorf("line 0 = %q, want raw probe/hit counts", lines[0])
	}
}

func approx(a, b float64) bool {
	d := a - b
	if d < 0 {
		d = -d
	}
	return d <= 1e-12+1e-9*b
}
