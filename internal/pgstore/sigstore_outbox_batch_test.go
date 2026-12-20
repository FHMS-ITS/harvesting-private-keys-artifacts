package pgstore_test

import (
	"bytes"
	"context"
	"fmt"
	"testing"

	"bn/internal/pgstore"
	"bn/internal/testsig"
	v1 "bn/schemas/gen/go/biased_nonces/v1"
)

func assertSigRowsIdentical(t *testing.T, label string, got, want []pgstore.SigRow) {
	t.Helper()
	if len(got) != len(want) {
		t.Fatalf("%s: len = %d, want %d", label, len(got), len(want))
	}
	for i := range want {
		if !bytes.Equal(got[i].R, want[i].R) || !bytes.Equal(got[i].S, want[i].S) || !bytes.Equal(got[i].MsgHash, want[i].MsgHash) {
			t.Fatalf("%s: row %d differs — got r=%x, want r=%x", label, i, got[i].R, want[i].R)
		}
	}
}

func TestFetchOutboxJobSignaturesEquivalence(t *testing.T) {
	resetSigs(t)
	s := newBareStore()
	ctx := context.Background()

	keyA, err := s.GetOrCreateKeyID(ctx, []byte("pk-outbox-batch-A"), v1.Curve_CURVE_SECP256K1, v1.Algo_ALGO_ECDSA)
	if err != nil {
		t.Fatalf("GetOrCreateKeyID A: %v", err)
	}
	keyB, err := s.GetOrCreateKeyID(ctx, []byte("pk-outbox-batch-B"), v1.Curve_CURVE_SECP256K1, v1.Algo_ALGO_ECDSA)
	if err != nil {
		t.Fatalf("GetOrCreateKeyID B: %v", err)
	}
	seqA := make([]int64, 10)
	for i := 0; i < 10; i++ {
		sig := testsig.ECDSA(t, 1)[0]
		seqA[i] = int64((i + 1) * 10)
		seedSig(t, keyA, sig.R, sig.S, sig.MsgHash, "ethereum", seqA[i])
	}
	seqB := make([]int64, 6)
	for i := 0; i < 6; i++ {
		sig := testsig.ECDSA(t, 1)[0]
		seqB[i] = int64((i + 1) * 10)
		seedSig(t, keyB, sig.R, sig.S, sig.MsgHash, "gnosis", seqB[i])
	}

	jobs := []pgstore.DrainedJob{
		{KeyID: keyA, Source: "ethereum", WindowEndSeqs: []int64{seqA[5]}},
		{KeyID: keyB, Source: "gnosis"},
		{KeyID: keyA, Source: "ethereum"},
		{KeyID: keyB, Source: "gnosis", WindowEndSeqs: []int64{seqB[2], seqB[5]}},
	}
	ns := []int{4, 3, 10, 2}

	got, err := s.FetchOutboxJobSignatures(ctx, jobs, ns)
	if err != nil {
		t.Fatalf("FetchOutboxJobSignatures: %v", err)
	}
	if len(got) != len(jobs) {
		t.Fatalf("got %d results, want %d", len(got), len(jobs))
	}
	for i, j := range jobs {
		label := fmt.Sprintf("job %d (key=%d source=%s)", i, j.KeyID, j.Source)
		if len(j.WindowEndSeqs) > 0 {
			if got[i].Oldest != nil {
				t.Fatalf("%s windowed: Oldest populated, want only Pool", label)
			}
			want, err := s.FetchSlideWindowPool(ctx, j.KeyID, j.Source, j.WindowEndSeqs, ns[i])
			if err != nil {
				t.Fatalf("%s FetchSlideWindowPool: %v", label, err)
			}
			assertPoolsIdentical(t, label, got[i].Pool, want)
		} else {
			if got[i].Pool != nil {
				t.Fatalf("%s oldest-N: Pool populated, want only Oldest", label)
			}
			want, err := s.FetchOldestSignatures(ctx, j.KeyID, j.Source, ns[i])
			if err != nil {
				t.Fatalf("%s FetchOldestSignatures: %v", label, err)
			}
			assertSigRowsIdentical(t, label, got[i].Oldest, want)
		}
	}
}

func TestFetchOutboxJobSignaturesLenMismatch(t *testing.T) {
	s := newBareStore()
	if _, err := s.FetchOutboxJobSignatures(context.Background(),
		[]pgstore.DrainedJob{{KeyID: 1, Source: "ethereum"}}, []int{}); err == nil {
		t.Fatal("mismatched jobs/ns lengths accepted; want an error")
	}
}
