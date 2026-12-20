package main

import (
	"errors"
	"testing"
	"time"

	bnv1 "bn/schemas/gen/go/biased_nonces/v1"
	"producer"
)

func entry(pubkey string, hash byte) producer.SigEntry {
	return producer.SigEntry{
		Pubkey: []byte(pubkey),
		Curve:  bnv1.Curve_CURVE_SECP256R1,
		Algo:   bnv1.Algo_ALGO_ECDSA,
		Source: tlsSourceName,
		Signature: &bnv1.Signature{
			MsgHash: []byte{hash},
			R:       []byte{0x01},
			S:       []byte{0x02},
		},
	}
}

func TestBundleBuffer_groupsByPubkey(t *testing.T) {
	var got []*bnv1.Bundle
	b := producer.NewPubkeyBuffer(100, 0, func(bundle *bnv1.Bundle) error {
		got = append(got, bundle)
		return nil
	})
	for _, e := range []producer.SigEntry{entry("AAAA", 1), entry("BBBB", 9), entry("AAAA", 2)} {
		if err := b.Add(time.Time{}, e); err != nil {
			t.Fatal(err)
		}
	}
	if len(got) != 0 {
		t.Fatalf("nothing should flush before FlushAll/cap, got %d", len(got))
	}
	if err := b.FlushAll(); err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 {
		t.Fatalf("expected 2 bundles, got %d", len(got))
	}
	bySigs := map[int]int{}
	for _, bundle := range got {
		bySigs[len(bundle.Signatures)]++
		if bundle.Curve != bnv1.Curve_CURVE_SECP256R1 || bundle.Algo != bnv1.Algo_ALGO_ECDSA || bundle.Source != tlsSourceName {
			t.Errorf("bundle header wrong: %+v", bundle)
		}
	}
	if bySigs[2] != 1 || bySigs[1] != 1 {
		t.Errorf("expected one 2-sig and one 1-sig bundle, got %v", bySigs)
	}
}

func TestBundleBuffer_flushesAtMaxSigs(t *testing.T) {
	var got []*bnv1.Bundle
	b := producer.NewPubkeyBuffer(2, 0, func(bundle *bnv1.Bundle) error {
		got = append(got, bundle)
		return nil
	})
	for i, e := range []producer.SigEntry{entry("AAAA", 1), entry("AAAA", 2), entry("AAAA", 3)} {
		if err := b.Add(time.Time{}, e); err != nil {
			t.Fatalf("add %d: %v", i, err)
		}
	}
	if len(got) != 1 || len(got[0].Signatures) != 2 {
		t.Fatalf("expected one flushed 2-sig bundle at the cap, got %d bundles", len(got))
	}
	if err := b.FlushAll(); err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || len(got[1].Signatures) != 1 {
		t.Fatalf("expected the residual 1-sig bundle on FlushAll, got %d bundles", len(got))
	}
}

func TestBundleBuffer_propagatesFlushError(t *testing.T) {
	sentinel := errors.New("sink down")
	b := producer.NewPubkeyBuffer(1, 0, func(*bnv1.Bundle) error { return sentinel })
	err := b.Add(time.Time{}, entry("AAAA", 1))
	if !errors.Is(err, sentinel) {
		t.Fatalf("expected sentinel flush error, got %v", err)
	}
}
