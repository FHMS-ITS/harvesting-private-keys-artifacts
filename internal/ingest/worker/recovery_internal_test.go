package worker

import (
	"bytes"
	"testing"
)

func TestDupCandidatesCollapsesExactDuplicates(t *testing.T) {
	mh := []byte("same-msg-hash")
	entries := make([]dupEntry, 0, 5000)
	for i := 0; i < 5000; i++ {
		entries = append(entries, dupEntry{s: []byte("s"), m: mh})
	}
	got := dupCandidates(entries)
	if len(got) != 1 {
		t.Fatalf("dupCandidates collapsed to %d entries, want 1 (exact dups carry no recovery info)", len(got))
	}
}

func TestDupCandidatesCapsDistinct(t *testing.T) {
	entries := make([]dupEntry, 0, 1000)
	for i := 0; i < 1000; i++ {
		entries = append(entries, dupEntry{s: []byte{byte(i)}, m: []byte{byte(i >> 8), byte(i)}})
	}
	got := dupCandidates(entries)
	if len(got) != dupDistinctCap {
		t.Fatalf("dupCandidates kept %d distinct entries, want dupDistinctCap=%d", len(got), dupDistinctCap)
	}
	for i := range got {
		if !bytes.Equal(got[i].m, entries[i].m) {
			t.Fatalf("kept entry %d msg_hash = %x, want %x (first-N-distinct, in order)", i, got[i].m, entries[i].m)
		}
	}
}

func TestDupCandidatesCollapseDoesNotEvictDistinct(t *testing.T) {
	var entries []dupEntry
	for d := 0; d < dupDistinctCap; d++ {
		for rep := 0; rep < 50; rep++ {
			entries = append(entries, dupEntry{s: []byte{byte(d)}, m: []byte{byte(d)}})
		}
	}
	got := dupCandidates(entries)
	if len(got) != dupDistinctCap {
		t.Fatalf("kept %d entries, want %d (exact dups collapse, distinct ones survive)", len(got), dupDistinctCap)
	}
}
