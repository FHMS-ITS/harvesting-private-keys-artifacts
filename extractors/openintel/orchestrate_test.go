package openintel

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	bnv1 "bn/schemas/gen/go/biased_nonces/v1"

	"github.com/parquet-go/parquet-go"
)

func run1(ctx context.Context, sink SubmitSink, cfg RunConfig) (Stats, error) {
	cfg.NewSink = func() (SubmitSink, error) { return sink, nil }
	cfg.Parallelism = 1
	return Run(ctx, cfg)
}

type recorderFactory struct {
	mu   sync.Mutex
	recs []*RecordingSubmitSink
}

func (f *recorderFactory) newSink() (SubmitSink, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	r := &RecordingSubmitSink{}
	f.recs = append(f.recs, r)
	return r, nil
}

func (f *recorderFactory) allBundles() []*bnv1.Bundle {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []*bnv1.Bundle
	for _, r := range f.recs {
		out = append(out, r.Bundles()...)
	}
	return out
}

func sigSet(bundles []*bnv1.Bundle) map[string]struct{} {
	set := map[string]struct{}{}
	for _, b := range bundles {
		for _, s := range b.Signatures {
			set[string(b.Pubkey)+"|"+string(s.R)+"|"+string(s.MsgHash)] = struct{}{}
		}
	}
	return set
}

func writeFixture(t *testing.T, dataDir, rel string) string {
	t.Helper()
	body, err := os.ReadFile("testdata_small.parquet")
	if err != nil {
		t.Fatal(err)
	}
	dst := filepath.Join(dataDir, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(dst, body, 0o644); err != nil {
		t.Fatal(err)
	}
	return dst
}

func dirEntryCount(t *testing.T, dir string) int {
	t.Helper()
	es, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	return len(es)
}

func TestRun_ProcessesAndMarksWithoutDeleting(t *testing.T) {
	dataDir, stateDir := t.TempDir(), t.TempDir()
	abs := writeFixture(t, dataDir, "year=2024/month=01/day=01/part-00000.parquet")
	rec := &RecordingSubmitSink{}

	stats, err := run1(context.Background(), rec, RunConfig{
		DataDir: dataDir, StateDir: stateDir, Dedup: false,
	})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if stats.Submitted != 239 {
		t.Errorf("Submitted = %d, want 239", stats.Submitted)
	}
	if len(rec.Bundles()) == 0 {
		t.Error("no bundles submitted")
	}
	if _, err := os.Stat(abs); err != nil {
		t.Errorf("input file was removed (%v); the mirror must be left intact", err)
	}
	if n := dirEntryCount(t, stateDir); n != 1 {
		t.Errorf("state dir has %d done-markers, want 1", n)
	}
}

func TestRun_ResumeSkipsDone(t *testing.T) {
	dataDir, stateDir := t.TempDir(), t.TempDir()
	writeFixture(t, dataDir, "year=2024/month=01/day=01/part-00000.parquet")
	cfg := RunConfig{DataDir: dataDir, StateDir: stateDir}

	if _, err := run1(context.Background(), &RecordingSubmitSink{}, cfg); err != nil {
		t.Fatalf("first Run: %v", err)
	}
	rec2 := &RecordingSubmitSink{}
	stats2, err := run1(context.Background(), rec2, cfg)
	if err != nil {
		t.Fatalf("second Run: %v", err)
	}
	if stats2.TotalECCRRSIG != 0 || stats2.Submitted != 0 {
		t.Errorf("resume did work: total=%d submitted=%d, want 0/0", stats2.TotalECCRRSIG, stats2.Submitted)
	}
	if len(rec2.Bundles()) != 0 {
		t.Errorf("resume submitted %d bundles, want 0", len(rec2.Bundles()))
	}
}

func TestRun_ModtimeChangeReprocesses(t *testing.T) {
	dataDir, stateDir := t.TempDir(), t.TempDir()
	abs := writeFixture(t, dataDir, "year=2024/month=01/day=01/part-00000.parquet")
	cfg := RunConfig{DataDir: dataDir, StateDir: stateDir}

	if _, err := run1(context.Background(), &RecordingSubmitSink{}, cfg); err != nil {
		t.Fatalf("first Run: %v", err)
	}
	future := time.Now().Add(48 * time.Hour)
	if err := os.Chtimes(abs, future, future); err != nil {
		t.Fatal(err)
	}
	stats, err := run1(context.Background(), &RecordingSubmitSink{}, cfg)
	if err != nil {
		t.Fatalf("second Run: %v", err)
	}
	if stats.Submitted != 239 {
		t.Errorf("modtime-changed file: Submitted = %d, want 239 (reprocessed)", stats.Submitted)
	}
}

func TestRun_ClearingStateDirReprocesses(t *testing.T) {
	dataDir, stateDir := t.TempDir(), t.TempDir()
	writeFixture(t, dataDir, "year=2024/month=01/day=01/part-00000.parquet")
	cfg := RunConfig{DataDir: dataDir, StateDir: stateDir}

	if _, err := run1(context.Background(), &RecordingSubmitSink{}, cfg); err != nil {
		t.Fatalf("first Run: %v", err)
	}
	entries, err := os.ReadDir(stateDir)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if err := os.Remove(filepath.Join(stateDir, e.Name())); err != nil {
			t.Fatal(err)
		}
	}
	stats, err := run1(context.Background(), &RecordingSubmitSink{}, cfg)
	if err != nil {
		t.Fatalf("second Run: %v", err)
	}
	if stats.Submitted != 239 {
		t.Errorf("cleared state dir: Submitted = %d, want 239 (reprocessed)", stats.Submitted)
	}
}

func TestRun_MultiFile(t *testing.T) {
	dataDir, stateDir := t.TempDir(), t.TempDir()
	writeFixture(t, dataDir, "year=2024/month=01/day=01/part-00000.parquet")
	writeFixture(t, dataDir, "year=2024/month=01/day=08/part-00000.parquet")
	writeFixture(t, dataDir, "year=2024/month=01/day=15/part-00000.parquet")
	rec := &RecordingSubmitSink{}

	stats, err := run1(context.Background(), rec, RunConfig{
		DataDir: dataDir, StateDir: stateDir, Dedup: false,
	})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if stats.Submitted != 3*239 {
		t.Errorf("Submitted = %d, want %d (3 files, no dedup)", stats.Submitted, 3*239)
	}
	if n := dirEntryCount(t, stateDir); n != 3 {
		t.Errorf("state dir has %d markers, want 3", n)
	}
}

func TestRun_DedupAcrossFiles(t *testing.T) {
	dataDir, stateDir := t.TempDir(), t.TempDir()
	writeFixture(t, dataDir, "year=2024/month=01/day=01/part-00000.parquet")
	writeFixture(t, dataDir, "year=2024/month=01/day=08/part-00000.parquet")
	rec := &RecordingSubmitSink{}

	stats, err := run1(context.Background(), rec, RunConfig{
		DataDir: dataDir, StateDir: stateDir, Dedup: true,
	})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if stats.Submitted != 239 {
		t.Errorf("Submitted = %d, want 239 (dedup collapses the identical repeat)", stats.Submitted)
	}
}

func TestRun_CanceledContextDoesNothing(t *testing.T) {
	dataDir, stateDir := t.TempDir(), t.TempDir()
	writeFixture(t, dataDir, "year=2024/month=01/day=01/part-00000.parquet")
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	_, err := run1(ctx, &RecordingSubmitSink{}, RunConfig{DataDir: dataDir, StateDir: stateDir})
	if err == nil {
		t.Fatal("Run with a canceled context returned nil error")
	}
	if n := dirEntryCount(t, stateDir); n != 0 {
		t.Errorf("state dir has %d markers after canceled run, want 0", n)
	}
}

func TestRun_EmitsProgress(t *testing.T) {
	dataDir, stateDir := t.TempDir(), t.TempDir()
	writeFixture(t, dataDir, "year=2024/month=01/day=01/part-00000.parquet")
	var buf bytes.Buffer

	_, err := run1(context.Background(), &RecordingSubmitSink{}, RunConfig{
		DataDir: dataDir, StateDir: stateDir, Progress: &buf,
	})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	out := buf.String()
	for _, want := range []string{"processing ", "verifying ", "verified ["} {
		if !strings.Contains(out, want) {
			t.Errorf("progress output missing %q; got:\n%s", want, out)
		}
	}
}

func readFixtureRows(t *testing.T) []Row {
	t.Helper()
	f, err := os.Open("testdata_small.parquet")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		t.Fatal(err)
	}
	pf, err := parquet.OpenFile(f, st.Size())
	if err != nil {
		t.Fatal(err)
	}
	var rows []Row
	if err := forEachRow(pf, func(r *Row) error { rows = append(rows, *r); return nil }); err != nil {
		t.Fatal(err)
	}
	return rows
}

func writeRowsParquet(t *testing.T, path string, rows []Row) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	w := parquet.NewGenericWriter[Row](f)
	if _, err := w.Write(rows); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestRun_CrossFileDNSKEYIndex(t *testing.T) {
	rows := readFixtureRows(t)
	var dnskeyRows, otherRows []Row
	for _, r := range rows {
		switch {
		case r.ResponseType == "DNSKEY":
			dnskeyRows = append(dnskeyRows, r)
		case r.ResponseType == "RRSIG" && r.RRSIGTypeCovered == "DNSKEY":
		default:
			otherRows = append(otherRows, r)
		}
	}
	if len(dnskeyRows) == 0 || len(otherRows) == 0 {
		t.Fatalf("fixture split empty: dnskey=%d other=%d", len(dnskeyRows), len(otherRows))
	}

	grouped := func() Stats {
		dataDir, stateDir := t.TempDir(), t.TempDir()
		writeRowsParquet(t, filepath.Join(dataDir, "date=x", "part-a.parquet"), dnskeyRows)
		writeRowsParquet(t, filepath.Join(dataDir, "date=x", "part-b.parquet"), otherRows)
		s, err := run1(context.Background(), &RecordingSubmitSink{}, RunConfig{DataDir: dataDir, StateDir: stateDir})
		if err != nil {
			t.Fatalf("grouped Run: %v", err)
		}
		return s
	}()

	split := func() Stats {
		dataDir, stateDir := t.TempDir(), t.TempDir()
		writeRowsParquet(t, filepath.Join(dataDir, "date=a", "part-a.parquet"), dnskeyRows)
		writeRowsParquet(t, filepath.Join(dataDir, "date=b", "part-b.parquet"), otherRows)
		s, err := run1(context.Background(), &RecordingSubmitSink{}, RunConfig{DataDir: dataDir, StateDir: stateDir})
		if err != nil {
			t.Fatalf("split Run: %v", err)
		}
		return s
	}()

	if grouped.Submitted == 0 {
		t.Error("grouped: expected RRSIGs to verify via the cross-file DNSKEY index, got 0 submitted")
	}
	if split.Submitted != 0 {
		t.Errorf("split: expected 0 submitted (DNSKEYs isolated in another partition), got %d", split.Submitted)
	}
	if split.DroppedByReason[DropNoDNSKEY] == 0 {
		t.Error("split: expected the records file's RRSIGs to drop as no-DNSKEY-at-signer")
	}
	if grouped.DroppedByReason[DropNoDNSKEY] >= split.DroppedByReason[DropNoDNSKEY] {
		t.Errorf("grouped no-DNSKEY drops (%d) should be far below split (%d)",
			grouped.DroppedByReason[DropNoDNSKEY], split.DroppedByReason[DropNoDNSKEY])
	}
}

func TestRun_SignatureMetadataCarriesDomain(t *testing.T) {
	dataDir, stateDir := t.TempDir(), t.TempDir()
	writeFixture(t, dataDir, "date=x/part-00000.parquet")
	rec := &RecordingSubmitSink{}

	if _, err := run1(context.Background(), rec, RunConfig{DataDir: dataDir, StateDir: stateDir}); err != nil {
		t.Fatalf("Run: %v", err)
	}
	bundles := rec.Bundles()
	if len(bundles) == 0 {
		t.Fatal("no bundles submitted")
	}
	checked := 0
	for _, b := range bundles {
		for _, sig := range b.Signatures {
			if sig.Metadata["name"] == "" {
				t.Errorf("signature metadata missing 'name' (the signed domain): %v", sig.Metadata)
			}
			if sig.Metadata["type_covered"] == "" {
				t.Errorf("signature metadata missing 'type_covered': %v", sig.Metadata)
			}
			checked++
		}
	}
	if checked == 0 {
		t.Fatal("no signatures to check")
	}
}

func TestRun_FailsLoudOnUnrecognizedSchema(t *testing.T) {
	type obsRow struct {
		QueryName      string `parquet:"query_name"`
		RRSIGAlgorithm int32  `parquet:"rrsig_algorithm"`
		RRSIGSignature string `parquet:"rrsig_signature"`
	}
	dataDir, stateDir := t.TempDir(), t.TempDir()
	path := filepath.Join(dataDir, "date=x", "obs.parquet")
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	w := parquet.NewGenericWriter[obsRow](f)
	if _, err := w.Write([]obsRow{{QueryName: "example.", RRSIGAlgorithm: 13, RRSIGSignature: "00"}}); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}

	_, err = run1(context.Background(), &RecordingSubmitSink{}, RunConfig{DataDir: dataDir, StateDir: stateDir})
	if err == nil {
		t.Fatal("expected Run to fail loud on a file lacking the fdns schema, got nil")
	}
	if !strings.Contains(err.Error(), "response_type") {
		t.Errorf("error should name the missing column, got: %v", err)
	}
	if n := dirEntryCount(t, stateDir); n != 0 {
		t.Errorf("a rejected file must not be marked done; found %d state entries", n)
	}
}

func TestRun_NoDoneMarkerWhenCheckpointRejects(t *testing.T) {
	dataDir, stateDir := t.TempDir(), t.TempDir()
	writeFixture(t, dataDir, filepath.Join("date=x", "part-00000.parquet"))

	factory := func() (SubmitSink, error) {
		r := &RecordingSubmitSink{}
		r.SetCheckpointErr(errors.New("server rejected 3 bundle(s)"))
		return r, nil
	}
	_, err := Run(context.Background(), RunConfig{
		DataDir: dataDir, StateDir: stateDir, Parallelism: 1, NewSink: factory,
	})
	if err == nil {
		t.Fatal("expected Run to fail when the sink Checkpoint reports a server rejection")
	}
	if n := dirEntryCount(t, stateDir); n != 0 {
		t.Errorf("a file whose Checkpoint rejected must NOT be marked done; found %d state entries", n)
	}
}

func TestRun_ValidatesConfig(t *testing.T) {
	dir := t.TempDir()
	okSink := func() (SubmitSink, error) { return &RecordingSubmitSink{}, nil }
	bad := []RunConfig{
		{StateDir: dir, Parallelism: 1, NewSink: okSink},
		{DataDir: dir, Parallelism: 1, NewSink: okSink},
		{DataDir: "/no/such/dir", StateDir: dir, Parallelism: 1, NewSink: okSink},
		{DataDir: dir, StateDir: dir, Parallelism: 0, NewSink: okSink},
		{DataDir: dir, StateDir: dir, Parallelism: 1, NewSink: nil},
	}
	for i, cfg := range bad {
		if _, err := Run(context.Background(), cfg); err == nil {
			t.Errorf("cfg[%d]: Run accepted invalid config", i)
		}
	}
}

func multiPartition(t *testing.T, n int) (dataDir, stateDir string) {
	t.Helper()
	dataDir, stateDir = t.TempDir(), t.TempDir()
	for i := 0; i < n; i++ {
		writeFixture(t, dataDir, filepath.Join("date="+strconv.Itoa(i), "part-00000.parquet"))
	}
	return dataDir, stateDir
}

func TestRun_ParallelMatchesSerial(t *testing.T) {
	runAt := func(par int) (Stats, map[string]struct{}) {
		dataDir, stateDir := multiPartition(t, 5)
		f := &recorderFactory{}
		st, err := Run(context.Background(), RunConfig{
			DataDir: dataDir, StateDir: stateDir, Dedup: true,
			Parallelism: par, NewSink: f.newSink,
		})
		if err != nil {
			t.Fatalf("Run(-j%d): %v", par, err)
		}
		return st, sigSet(f.allBundles())
	}

	s1, set1 := runAt(1)
	sN, setN := runAt(4)

	if len(set1) == 0 {
		t.Fatal("no signatures submitted")
	}
	if !reflect.DeepEqual(set1, setN) {
		t.Errorf("submitted signature set differs by parallelism: |-j1|=%d |-j4|=%d", len(set1), len(setN))
	}
	if s1.TotalECCRRSIG != sN.TotalECCRRSIG {
		t.Errorf("TotalECCRRSIG: -j1=%d -j4=%d", s1.TotalECCRRSIG, sN.TotalECCRRSIG)
	}
	if !reflect.DeepEqual(s1.DroppedByReason, sN.DroppedByReason) {
		t.Errorf("DroppedByReason differ: -j1=%v -j4=%v", s1.DroppedByReason, sN.DroppedByReason)
	}
	if s1.Submitted+s1.Deduped != sN.Submitted+sN.Deduped {
		t.Errorf("Submitted+Deduped (parallelism-invariant): -j1=%d -j4=%d",
			s1.Submitted+s1.Deduped, sN.Submitted+sN.Deduped)
	}
}

func TestRun_ParallelDeterministic(t *testing.T) {
	runOnce := func() (Stats, map[string]struct{}) {
		dataDir, stateDir := multiPartition(t, 5)
		f := &recorderFactory{}
		st, err := Run(context.Background(), RunConfig{
			DataDir: dataDir, StateDir: stateDir, Dedup: true,
			Parallelism: 4, NewSink: f.newSink,
		})
		if err != nil {
			t.Fatalf("Run: %v", err)
		}
		return st, sigSet(f.allBundles())
	}
	a, setA := runOnce()
	b, setB := runOnce()
	if a.TotalECCRRSIG != b.TotalECCRRSIG {
		t.Errorf("TotalECCRRSIG not deterministic: %d vs %d", a.TotalECCRRSIG, b.TotalECCRRSIG)
	}
	if !reflect.DeepEqual(a.DroppedByReason, b.DroppedByReason) {
		t.Errorf("DroppedByReason not deterministic: %v vs %v", a.DroppedByReason, b.DroppedByReason)
	}
	if !reflect.DeepEqual(setA, setB) {
		t.Errorf("stored signature set not deterministic: |a|=%d |b|=%d", len(setA), len(setB))
	}
}

func TestRun_ParallelResume(t *testing.T) {
	dataDir, stateDir := multiPartition(t, 6)
	cfg := func(f *recorderFactory) RunConfig {
		return RunConfig{DataDir: dataDir, StateDir: stateDir, Dedup: true, Parallelism: 3, NewSink: f.newSink}
	}
	if _, err := Run(context.Background(), cfg(&recorderFactory{})); err != nil {
		t.Fatalf("first Run: %v", err)
	}
	f2 := &recorderFactory{}
	st, err := Run(context.Background(), cfg(f2))
	if err != nil {
		t.Fatalf("second Run: %v", err)
	}
	if st.TotalECCRRSIG != 0 || st.Submitted != 0 {
		t.Errorf("resume did work: total=%d submitted=%d, want 0/0", st.TotalECCRRSIG, st.Submitted)
	}
	if n := len(f2.allBundles()); n != 0 {
		t.Errorf("resume submitted %d bundles, want 0", n)
	}
}

func TestHotPathAvoidsProcessGlobalVerify(t *testing.T) {
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		src := string(b)
		if strings.Contains(src, "dns.SigSink =") {
			t.Errorf("%s assigns dns.SigSink; the extractor must verify via VerifyCollect, not the process-global sink", f)
		}
		if strings.Contains(src, ".Verify(") {
			t.Errorf("%s calls .Verify(; the extractor must use VerifyCollect so verification is reentrant", f)
		}
	}
}
