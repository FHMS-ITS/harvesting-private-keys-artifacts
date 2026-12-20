package openintel

import (
	"context"
	"testing"

	"github.com/zmap/dns"
)

func TestDedup_SecondPassSkipsAlreadySubmitted(t *testing.T) {
	submitCalls := 0
	e := newEngine(func(dns.SigResult, sigProvenance) error { submitCalls++; return nil }, true)

	s1, err := e.run(context.Background(), openFixture(t))
	if err != nil {
		t.Fatalf("run1: %v", err)
	}
	sub1, ded1, tot1, drop1 := s1.Submitted, s1.Deduped, s1.TotalECCRRSIG, s1.totalDropped()
	if sub1 != 239 || ded1 != 0 {
		t.Fatalf("run1: submitted=%d deduped=%d, want 239/0", sub1, ded1)
	}
	if submitCalls != 239 {
		t.Fatalf("run1: onSig calls=%d, want 239", submitCalls)
	}

	s2, err := e.run(context.Background(), openFixture(t))
	if err != nil {
		t.Fatalf("run2: %v", err)
	}
	if s2.Submitted != 239 {
		t.Errorf("run2 total Submitted=%d, want 239 (no new submits)", s2.Submitted)
	}
	if submitCalls != 239 {
		t.Errorf("onSig called %d times overall, want 239 (nothing re-submitted)", submitCalls)
	}
	if s2.Deduped != 239 {
		t.Errorf("run2 Deduped=%d, want 239", s2.Deduped)
	}
	if s2.TotalECCRRSIG != 2*tot1 {
		t.Errorf("TotalECCRRSIG=%d, want %d", s2.TotalECCRRSIG, 2*tot1)
	}
	if s2.totalDropped() != 2*drop1 {
		t.Errorf("dropped=%d, want %d (dropped sigs re-attempt, not deduped)", s2.totalDropped(), 2*drop1)
	}
	if err := s2.CheckInvariant(); err != nil {
		t.Fatalf("invariant after two passes: %v", err)
	}
}

func TestDedup_DisabledResubmits(t *testing.T) {
	submitCalls := 0
	e := newEngine(func(dns.SigResult, sigProvenance) error { submitCalls++; return nil }, false)

	if _, err := e.run(context.Background(), openFixture(t)); err != nil {
		t.Fatalf("run1: %v", err)
	}
	s2, err := e.run(context.Background(), openFixture(t))
	if err != nil {
		t.Fatalf("run2: %v", err)
	}
	if s2.Submitted != 2*239 {
		t.Errorf("Submitted=%d, want 478 (no dedup → resubmit)", s2.Submitted)
	}
	if s2.Deduped != 0 {
		t.Errorf("Deduped=%d, want 0 (dedup disabled)", s2.Deduped)
	}
	if submitCalls != 478 {
		t.Errorf("onSig called %d times, want 478", submitCalls)
	}
}
