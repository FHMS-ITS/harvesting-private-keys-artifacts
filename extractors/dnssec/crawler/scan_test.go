package main

import (
	"encoding/json"
	"testing"
)

func TestFormatScanLine_RoundTrip(t *testing.T) {
	s := DomainScan{
		Domain:         "example.com",
		KeyTypes:       []string{"ECDSAP256SHA256", "RSASHA256"},
		RequestsMade:   8,
		CachedRequests: 3,
		ScanDate:       1700000000,
	}
	line, err := formatScanLine(s)
	if err != nil {
		t.Fatalf("formatScanLine: %v", err)
	}
	var got DomainScan
	if err := json.Unmarshal([]byte(line), &got); err != nil {
		t.Fatalf("re-parse: %v", err)
	}
	if got.Domain != s.Domain {
		t.Errorf("domain round-trip: %q", got.Domain)
	}
	if len(got.KeyTypes) != 2 || got.KeyTypes[0] != "ECDSAP256SHA256" {
		t.Errorf("key_types round-trip: %v", got.KeyTypes)
	}
	if got.RequestsMade != 8 || got.CachedRequests != 3 || got.ScanDate != 1700000000 {
		t.Errorf("counters round-trip: %+v", got)
	}
}

func TestFormatScanLine_EmptyKeyTypesEmitsEmptyArray(t *testing.T) {
	s := DomainScan{Domain: "no-dnskey.example", KeyTypes: []string{}}
	line, err := formatScanLine(s)
	if err != nil {
		t.Fatal(err)
	}
	want := `"key_types":[]`
	if !contains(line, want) {
		t.Errorf("missing %s in %s", want, line)
	}
}

func contains(haystack, needle string) bool {
	for i := 0; i+len(needle) <= len(haystack); i++ {
		if haystack[i:i+len(needle)] == needle {
			return true
		}
	}
	return false
}
