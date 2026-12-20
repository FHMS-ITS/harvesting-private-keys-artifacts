package openintel

import (
	"context"
	"strings"
	"testing"

	"github.com/zmap/dns"
)

func TestStatsInvariantAndReport(t *testing.T) {
	e := newEngine(func(dns.SigResult, sigProvenance) error { return nil }, true)
	stats, err := e.run(context.Background(), openFixture(t))
	if err != nil {
		t.Fatalf("run: %v", err)
	}

	if err := stats.CheckInvariant(); err != nil {
		t.Fatalf("invariant should hold: %v", err)
	}

	report := stats.Report()
	t.Log("\n" + report)

	wantContains := []string{
		"total ECC RRSIGs : 294",
		"submitted        : 239",
		"ecdsa-p256  : 161",
		"ecdsa-p384  : 20",
		"ed25519     : 39",
		"ed448       : 19",
		"no-dnskey-at-signer",
		"[A:10 AAAA:1",
		"unsupported-dnskey-algo",
		"invariant        : ok",
	}
	for _, sub := range wantContains {
		if !strings.Contains(report, sub) {
			t.Errorf("report missing %q\n---\n%s", sub, report)
		}
	}
}

func TestCheckInvariant_CatchesMismatch(t *testing.T) {
	bad := Stats{
		TotalECCRRSIG:   10,
		Submitted:       3,
		DroppedByReason: map[DropReason]int{DropNoDNSKEY: 2},
	}
	if err := bad.CheckInvariant(); err == nil {
		t.Fatal("CheckInvariant returned nil for a broken invariant")
	}

	ok := Stats{
		TotalECCRRSIG:   10,
		Submitted:       3,
		Deduped:         5,
		DroppedByReason: map[DropReason]int{DropNoDNSKEY: 2},
	}
	if err := ok.CheckInvariant(); err != nil {
		t.Fatalf("CheckInvariant should accept deduped in the accounting: %v", err)
	}
}

func TestDropReasonString(t *testing.T) {
	seen := map[string]bool{}
	for r := DropNoDNSKEY; r <= DropUnsupportedDNSKEYAlgo; r++ {
		s := r.String()
		if strings.HasPrefix(s, "drop-reason-") {
			t.Errorf("DropReason(%d) has no name", int(r))
		}
		if seen[s] {
			t.Errorf("duplicate DropReason slug %q", s)
		}
		seen[s] = true
	}
}
