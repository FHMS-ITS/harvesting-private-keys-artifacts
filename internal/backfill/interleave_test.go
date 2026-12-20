package backfill

import (
	"errors"
	"fmt"
	"strconv"
	"strings"
	"testing"

	v1 "bn/schemas/gen/go/biased_nonces/v1"
)

func mkPendingRecord(offset, nchunks int) *pendingRecord {
	chunks := make([]*v1.Bundle, nchunks)
	sigs := 0
	for c := range chunks {
		chunks[c] = &v1.Bundle{
			Pubkey:     []byte(fmt.Sprintf("rec%d", offset)),
			Signatures: []*v1.Signature{{MsgHash: []byte(strconv.Itoa(c))}},
		}
		sigs++
	}
	return &pendingRecord{
		submissionID: fmt.Sprintf("sub%d", offset),
		offset:       offset,
		chunks:       chunks,
		sigsLeft:     sigs,
	}
}

func recordSource(recs ...*pendingRecord) func() (*pendingRecord, error) {
	i := 0
	return func() (*pendingRecord, error) {
		if i >= len(recs) {
			return nil, nil
		}
		r := recs[i]
		i++
		return r, nil
	}
}

func TestInterleaveChunksSpreadsMegaKeyAcrossWindow(t *testing.T) {
	const megaChunks = 5
	recs := []*pendingRecord{mkPendingRecord(0, megaChunks)}
	for off := 1; off <= 20; off++ {
		recs = append(recs, mkPendingRecord(off, 1))
	}

	var got []string
	emit := func(rc *pendingRecord, c *v1.Bundle) error {
		got = append(got, fmt.Sprintf("%d:%s", rc.offset, c.Signatures[0].MsgHash))
		return nil
	}
	if err := interleaveChunks(4, 1<<30, recordSource(recs...), emit); err != nil {
		t.Fatalf("interleaveChunks: %v", err)
	}

	if len(got) != 25 {
		t.Fatalf("emitted %d chunks, want 25: %v", len(got), got)
	}
	var megaSeq []string
	for _, g := range got {
		if strings.HasPrefix(g, "0:") {
			megaSeq = append(megaSeq, g)
		}
	}
	wantSeq := []string{"0:0", "0:1", "0:2", "0:3", "0:4"}
	if strings.Join(megaSeq, ",") != strings.Join(wantSeq, ",") {
		t.Fatalf("mega-key chunk order = %v, want %v (per-key order not preserved)", megaSeq, wantSeq)
	}
	for i := 1; i < len(got); i++ {
		if strings.HasPrefix(got[i], "0:") && strings.HasPrefix(got[i-1], "0:") {
			t.Fatalf("mega-key chunks %s and %s emitted adjacently (contiguous run): %v", got[i-1], got[i], got)
		}
	}
}

func TestInterleaveChunksAdmitsOversizedLoneRecord(t *testing.T) {
	rec := mkPendingRecord(0, 3)
	rec.sigsLeft = 1_000_000
	var got int
	emit := func(rc *pendingRecord, c *v1.Bundle) error { got++; return nil }
	if err := interleaveChunks(8, 10, recordSource(rec), emit); err != nil {
		t.Fatalf("interleaveChunks: %v", err)
	}
	if got != 3 {
		t.Fatalf("emitted %d chunks, want 3 (the oversized record must still drain)", got)
	}
}

func TestInterleaveChunksHoldsBackOverCapRecord(t *testing.T) {
	small1 := mkPendingRecord(1, 1)
	big := mkPendingRecord(2, 12)
	small2 := mkPendingRecord(3, 1)

	var got []string
	emit := func(rc *pendingRecord, c *v1.Bundle) error {
		got = append(got, fmt.Sprintf("%d:%s", rc.offset, c.Signatures[0].MsgHash))
		return nil
	}
	if err := interleaveChunks(8, 5, recordSource(small1, big, small2), emit); err != nil {
		t.Fatalf("interleaveChunks: %v", err)
	}
	if len(got) != 14 {
		t.Fatalf("emitted %d chunks, want 14 (1 + 12 + 1): %v", len(got), got)
	}
	var bigSeq []string
	for _, g := range got {
		if strings.HasPrefix(g, "2:") {
			bigSeq = append(bigSeq, g)
		}
	}
	want := []string{"2:0", "2:1", "2:2", "2:3", "2:4", "2:5", "2:6", "2:7", "2:8", "2:9", "2:10", "2:11"}
	if strings.Join(bigSeq, ",") != strings.Join(want, ",") {
		t.Fatalf("over-cap record chunk order = %v, want %v", bigSeq, want)
	}
}

func TestInterleaveChunksPropagatesEmitError(t *testing.T) {
	boom := errors.New("boom")
	emit := func(rc *pendingRecord, c *v1.Bundle) error { return boom }
	err := interleaveChunks(4, 1<<30, recordSource(mkPendingRecord(0, 3)), emit)
	if !errors.Is(err, boom) {
		t.Fatalf("interleaveChunks error = %v, want boom", err)
	}
}
