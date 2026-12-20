package pgstore_test

import (
	"context"
	"fmt"
	"testing"

	"bn/internal/pgstore"
)

func seedKeyCount(t *testing.T, id int, source string, curve, algo int16, sigCount int64, status int16) {
	t.Helper()
	pubkey := []byte(fmt.Sprintf("pk-%06d", id))
	if _, err := pool.Exec(context.Background(),
		`INSERT INTO bn.keys (pubkey, source, curve, algo, signature_count, last_scheduled_signature_count, status)
		 VALUES ($1,$2,$3,$4,$5::bigint,0,$6)`,
		pubkey, source, curve, algo, sigCount, status); err != nil {
		t.Fatalf("seedKeyCount %d: %v", id, err)
	}
}

func TestSignatureCountHistograms_SingleTriple(t *testing.T) {
	reset(t)
	registerSource(t, "bitcoin", true)
	seedKeyCount(t, 1, "bitcoin", 1, 1, 5, 1)
	seedKeyCount(t, 2, "bitcoin", 1, 1, 5, 1)
	seedKeyCount(t, 3, "bitcoin", 1, 1, 10, 1)

	got, err := newBareStore().SignatureCountHistograms(context.Background(), pgstore.CountHistogramQuery{})
	if err != nil {
		t.Fatalf("SignatureCountHistograms: %v", err)
	}
	if len(got) != 1 {
		t.Fatalf("want 1 histogram, got %d: %+v", len(got), got)
	}
	h := got[0]
	if h.Source != "bitcoin" || h.Curve != 1 || h.Algo != 1 {
		t.Errorf("triple = %s/%d/%d, want bitcoin/1/1", h.Source, h.Curve, h.Algo)
	}
	if !h.Normalized {
		t.Errorf("Normalized = false, want true (bitcoin)")
	}
	if h.Pubkeys != 3 {
		t.Errorf("Pubkeys = %d, want 3", h.Pubkeys)
	}
	if h.Signatures != 20 {
		t.Errorf("Signatures = %d, want 20", h.Signatures)
	}
	if h.MaxSignatureCount != 10 {
		t.Errorf("MaxSignatureCount = %d, want 10", h.MaxSignatureCount)
	}
	if h.Hist[5] != 2 || h.Hist[10] != 1 || len(h.Hist) != 2 {
		t.Errorf("Hist = %v, want {5:2, 10:1}", h.Hist)
	}
}

func TestSignatureCountHistograms_MultiTripleFilters(t *testing.T) {
	reset(t)
	registerSource(t, "bitcoin", true)
	registerSource(t, "cardano", false)
	seedKeyCount(t, 10, "bitcoin", 1, 1, 3, 1)
	seedKeyCount(t, 11, "bitcoin", 1, 1, 7, 1)
	seedKeyCount(t, 12, "bitcoin", 1, 2, 4, 1)
	seedKeyCount(t, 13, "cardano", 8, 3, 9, 1)
	seedKeyCount(t, 14, "@pooled", 1, 1, 100, 1)
	seedKeyCount(t, 15, "bitcoin", 1, 1, 0, 1)

	got, err := newBareStore().SignatureCountHistograms(context.Background(), pgstore.CountHistogramQuery{})
	if err != nil {
		t.Fatalf("SignatureCountHistograms: %v", err)
	}
	if len(got) != 3 {
		t.Fatalf("want 3 histograms (no @pooled), got %d: %+v", len(got), got)
	}
	byKey := map[string]pgstore.CountHistogram{}
	for _, h := range got {
		if h.Source == "@pooled" {
			t.Fatalf("@pooled leaked into histograms: %+v", h)
		}
		byKey[fmt.Sprintf("%s/%d/%d", h.Source, h.Curve, h.Algo)] = h
	}
	btc := byKey["bitcoin/1/1"]
	if btc.Pubkeys != 2 || btc.Signatures != 10 || btc.MaxSignatureCount != 7 {
		t.Errorf("bitcoin/1/1 = pk %d sig %d max %d, want 2/10/7 (N=0 excluded)",
			btc.Pubkeys, btc.Signatures, btc.MaxSignatureCount)
	}
	if !btc.Normalized {
		t.Errorf("bitcoin normalized = false, want true")
	}
	if _, ok := btc.Hist[0]; ok {
		t.Errorf("bitcoin/1/1 Hist has an N=0 bin: %v", btc.Hist)
	}
	if card := byKey["cardano/8/3"]; card.Normalized {
		t.Errorf("cardano normalized = true, want false")
	}
	if _, ok := byKey["bitcoin/1/2"]; !ok {
		t.Errorf("missing bitcoin/1/2 (schnorr) histogram")
	}
}

func TestSignatureCountHistograms_SingleTripleFilter(t *testing.T) {
	reset(t)
	registerSource(t, "bitcoin", true)
	seedKeyCount(t, 20, "bitcoin", 1, 1, 5, 1)
	seedKeyCount(t, 21, "bitcoin", 1, 2, 6, 1)

	got, err := newBareStore().SignatureCountHistograms(context.Background(),
		pgstore.CountHistogramQuery{Source: "bitcoin", Curve: 1, Algo: 1})
	if err != nil {
		t.Fatalf("SignatureCountHistograms: %v", err)
	}
	if len(got) != 1 || got[0].Algo != 1 {
		t.Fatalf("want only bitcoin/1/1, got %+v", got)
	}
}

func TestSignatureCountHistograms_ActiveOnly(t *testing.T) {
	reset(t)
	registerSource(t, "bitcoin", true)
	seedKeyCount(t, 30, "bitcoin", 1, 1, 5, 1)
	seedKeyCount(t, 31, "bitcoin", 1, 1, 5, 2)

	all, err := newBareStore().SignatureCountHistograms(context.Background(), pgstore.CountHistogramQuery{})
	if err != nil {
		t.Fatalf("all: %v", err)
	}
	if all[0].Pubkeys != 2 {
		t.Errorf("default Pubkeys = %d, want 2 (all statuses)", all[0].Pubkeys)
	}
	active, err := newBareStore().SignatureCountHistograms(context.Background(),
		pgstore.CountHistogramQuery{ActiveOnly: true})
	if err != nil {
		t.Fatalf("active: %v", err)
	}
	if active[0].Pubkeys != 1 {
		t.Errorf("ActiveOnly Pubkeys = %d, want 1 (status=1 only)", active[0].Pubkeys)
	}
}
