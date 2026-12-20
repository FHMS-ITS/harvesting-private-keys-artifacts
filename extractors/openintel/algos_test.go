package openintel

import (
	"context"
	"path/filepath"
	"testing"
)

func runFixtureAlgos(t *testing.T, algos map[int32]bool) Stats {
	t.Helper()
	dataDir, stateDir := t.TempDir(), t.TempDir()
	writeFixture(t, dataDir, filepath.Join("date=x", "part-00000.parquet"))
	s, err := Run(context.Background(), RunConfig{
		DataDir:     dataDir,
		StateDir:    stateDir,
		Parallelism: 1,
		Algos:       algos,
		NewSink:     func() (SubmitSink, error) { return &RecordingSubmitSink{}, nil },
	})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	return s
}

func onlyFamilies(t *testing.T, s Stats, want map[int32]bool, label string) {
	t.Helper()
	for alg, n := range s.SubmittedByAlgo {
		if n > 0 && !want[alg] {
			t.Errorf("%s: submitted %d sigs of out-of-scope algorithm %d", label, n, alg)
		}
	}
}

func TestRun_AlgoFilter_PartitionsByFamily(t *testing.T) {
	both := runFixtureAlgos(t, nil)
	ec := runFixtureAlgos(t, map[int32]bool{13: true, 14: true})
	ed := runFixtureAlgos(t, map[int32]bool{15: true, 16: true})

	if both.Submitted == 0 {
		t.Fatal("baseline submitted 0 — fixture unexpectedly empty")
	}
	if ec.Submitted == 0 || ed.Submitted == 0 {
		t.Fatalf("fixture must carry both families; ecdsa=%d eddsa=%d", ec.Submitted, ed.Submitted)
	}

	onlyFamilies(t, ec, map[int32]bool{13: true, 14: true}, "ecdsa-only")
	onlyFamilies(t, ed, map[int32]bool{15: true, 16: true}, "eddsa-only")

	if ec.Submitted+ed.Submitted != both.Submitted {
		t.Errorf("ecdsa(%d) + eddsa(%d) != both(%d)", ec.Submitted, ed.Submitted, both.Submitted)
	}
	if ec.TotalECCRRSIG+ed.TotalECCRRSIG != both.TotalECCRRSIG {
		t.Errorf("TotalECCRRSIG: ecdsa(%d) + eddsa(%d) != both(%d) — a filtered algo was still counted",
			ec.TotalECCRRSIG, ed.TotalECCRRSIG, both.TotalECCRRSIG)
	}
}
