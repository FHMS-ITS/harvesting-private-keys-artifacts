package openintel

import (
	"context"
	"errors"
	"reflect"
	"sort"
	"testing"

	"github.com/parquet-go/parquet-go"
	"github.com/zmap/dns"
)

func TestEngineRun(t *testing.T) {
	pf := openFixture(t)

	var sigs []dns.SigResult
	e := newEngine(func(sr dns.SigResult, _ sigProvenance) error {
		sigs = append(sigs, sr)
		return nil
	}, true)
	stats, err := e.run(context.Background(), pf)
	if err != nil {
		t.Fatalf("run: %v", err)
	}

	dropSum := 0
	for _, v := range stats.DroppedByReason {
		dropSum += v
	}
	if stats.TotalECCRRSIG != stats.Submitted+dropSum {
		t.Errorf("invariant broken: total=%d != submitted=%d + drops=%d", stats.TotalECCRRSIG, stats.Submitted, dropSum)
	}
	if len(sigs) != stats.Submitted {
		t.Errorf("onSig calls=%d != Submitted=%d", len(sigs), stats.Submitted)
	}
	for i, sr := range sigs {
		if len(sr.R) == 0 || len(sr.S) == 0 || len(sr.Hash) == 0 {
			t.Fatalf("emitted sig %d has empty R/S/Hash: %+v", i, sr)
		}
	}

	wantType := map[string]int{
		"A": 106, "AAAA": 12, "NS": 12, "MX": 12, "SOA": 12, "TXT": 14, "CAA": 12, "CDS": 12,
		"DNSKEY": 10, "CDNSKEY": 12, "NSEC3PARAM": 12, "CNAME": 12, "DS": 1,
	}
	for ty, want := range wantType {
		if got := stats.SubmittedByType[ty]; got != want {
			t.Errorf("SubmittedByType[%s] = %d, want %d", ty, got, want)
		}
	}
	if stats.Submitted != 239 {
		t.Errorf("Submitted = %d, want 239", stats.Submitted)
	}
	wantAlgo := map[int32]int{13: 161, 14: 20, 15: 39, 16: 19}
	for alg, want := range wantAlgo {
		if got := stats.SubmittedByAlgo[alg]; got != want {
			t.Errorf("SubmittedByAlgo[%d] = %d, want %d", alg, got, want)
		}
	}

	wantDrop := map[DropReason]int{
		DropNoDNSKEY: 23, DropKeytagMiss: 2, DropVerifyFailed: 2,
		DropDeferredNSEC: 13, DropDeferredNSEC3: 13, DropUnsupportedDNSKEYAlgo: 2,
	}
	for reason, count := range stats.DroppedByReason {
		if wantDrop[reason] != count {
			t.Errorf("DroppedByReason[%d] = %d, want %d", reason, count, wantDrop[reason])
		}
	}
	for reason, want := range wantDrop {
		if stats.DroppedByReason[reason] != want {
			t.Errorf("DroppedByReason[%d] = %d, want %d", reason, stats.DroppedByReason[reason], want)
		}
	}
	t.Logf("stats: total=%d submitted=%d drops=%v", stats.TotalECCRRSIG, stats.Submitted, stats.DroppedByReason)
}

func TestEngineRun_OnSigErrorPropagates(t *testing.T) {
	pf := openFixture(t)
	sentinel := errors.New("boom")
	e := newEngine(func(dns.SigResult, sigProvenance) error { return sentinel }, true)
	if _, err := e.run(context.Background(), pf); !errors.Is(err, sentinel) {
		t.Fatalf("run err = %v, want sentinel", err)
	}
}

func runEngineStats(t *testing.T, pf *parquet.File) Stats {
	t.Helper()
	e := newEngine(func(dns.SigResult, sigProvenance) error { return nil }, false)
	s, err := e.run(context.Background(), pf)
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	return s
}

func TestEngineRun_OrderIndependent(t *testing.T) {
	contiguous := runEngineStats(t, openFixture(t))

	rows := readAllRows(t, openFixture(t))
	sort.SliceStable(rows, func(i, j int) bool {
		return rows[i].ResponseType < rows[j].ResponseType
	})
	runs, distinct := queryNameRuns(rows)
	if runs <= distinct {
		t.Fatalf("reordered rows not fragmented (runs=%d, distinct=%d)", runs, distinct)
	}
	t.Logf("fragmented layout: %d query_name runs over %d distinct names", runs, distinct)

	fragmented := runEngineStats(t, writeTempParquet(t, rows))

	if fragmented.TotalECCRRSIG != contiguous.TotalECCRRSIG {
		t.Errorf("TotalECCRRSIG: fragmented=%d contiguous=%d", fragmented.TotalECCRRSIG, contiguous.TotalECCRRSIG)
	}
	if fragmented.Submitted != contiguous.Submitted {
		t.Errorf("Submitted: fragmented=%d contiguous=%d (row order changed the result)",
			fragmented.Submitted, contiguous.Submitted)
	}
	if !reflect.DeepEqual(fragmented.SubmittedByType, contiguous.SubmittedByType) {
		t.Errorf("SubmittedByType differs:\n frag=%v\n cont=%v", fragmented.SubmittedByType, contiguous.SubmittedByType)
	}
	if !reflect.DeepEqual(fragmented.SubmittedByAlgo, contiguous.SubmittedByAlgo) {
		t.Errorf("SubmittedByAlgo differs:\n frag=%v\n cont=%v", fragmented.SubmittedByAlgo, contiguous.SubmittedByAlgo)
	}
	if !reflect.DeepEqual(fragmented.DroppedByReason, contiguous.DroppedByReason) {
		t.Errorf("DroppedByReason differs:\n frag=%v\n cont=%v", fragmented.DroppedByReason, contiguous.DroppedByReason)
	}
	if !reflect.DeepEqual(fragmented.DNSKEYIndexedByAlgo, contiguous.DNSKEYIndexedByAlgo) {
		t.Errorf("DNSKEYIndexedByAlgo differs:\n frag=%v\n cont=%v", fragmented.DNSKEYIndexedByAlgo, contiguous.DNSKEYIndexedByAlgo)
	}
}

func queryNameRuns(rows []Row) (runs, distinct int) {
	seen := map[string]struct{}{}
	prev := ""
	first := true
	for i := range rows {
		qn := rows[i].QueryName
		if first || qn != prev {
			runs++
			prev = qn
			first = false
		}
		seen[qn] = struct{}{}
	}
	return runs, len(seen)
}

func TestVerifyFile_HonorsCanceledContext(t *testing.T) {
	pf := openFixture(t)
	e := newEngine(func(dns.SigResult, sigProvenance) error { return nil }, false)
	e.resetIndex()
	if err := e.indexFile(context.Background(), pf); err != nil {
		t.Fatalf("indexFile: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	stats, err := e.verifyFile(ctx, pf)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("verifyFile with a cancelled ctx: err = %v, want context.Canceled", err)
	}
	if stats.Submitted != 0 {
		t.Errorf("cancelled verify submitted %d signatures, want 0 (aborted before the verify loop)", stats.Submitted)
	}
}
