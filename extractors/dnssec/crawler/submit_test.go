package main

import (
	"bytes"
	"errors"
	"testing"
	"time"

	bnv1 "bn/schemas/gen/go/biased_nonces/v1"
)

func mkEntry(pubkey []byte, sig *bnv1.Signature) sigEntry {
	return sigEntry{
		pubkey:         pubkey,
		curve:          bnv1.Curve_CURVE_SECP256R1,
		algo:           bnv1.Algo_ALGO_ECDSA,
		source:         "dnssec",
		pubkeyMetadata: map[string]string{"zone": "example.com.", "flags": "256", "algorithm": "13"},
		signature:      sig,
	}
}

func mkSig(i byte) *bnv1.Signature {
	h := bytes.Repeat([]byte{i}, 32)
	r := bytes.Repeat([]byte{i + 1}, 32)
	s := bytes.Repeat([]byte{i + 2}, 32)
	return &bnv1.Signature{MsgHash: h, R: r, S: s}
}

type recorder struct {
	bundles []*bnv1.Bundle
	err     error
}

func (r *recorder) flush(b *bnv1.Bundle) error {
	if r.err != nil {
		return r.err
	}
	r.bundles = append(r.bundles, b)
	return nil
}

func TestPubkeyBuffer_SizeFlush(t *testing.T) {
	rec := &recorder{}
	buf := NewPubkeyBuffer(3, time.Second, rec.flush)

	pk := []byte("pubkeyA")
	now := time.Unix(0, 0)

	if err := buf.Add(now, mkEntry(pk, mkSig(1))); err != nil {
		t.Fatal(err)
	}
	if err := buf.Add(now, mkEntry(pk, mkSig(2))); err != nil {
		t.Fatal(err)
	}
	if got := len(rec.bundles); got != 0 {
		t.Fatalf("flushed too early after 2 sigs: %d bundles", got)
	}

	if err := buf.Add(now, mkEntry(pk, mkSig(3))); err != nil {
		t.Fatal(err)
	}
	if got := len(rec.bundles); got != 1 {
		t.Fatalf("after Mth sig: %d bundles, want 1", got)
	}
	got := rec.bundles[0]
	if !bytes.Equal(got.Pubkey, pk) {
		t.Errorf("Bundle.Pubkey = %x, want %x", got.Pubkey, pk)
	}
	if got.Curve != bnv1.Curve_CURVE_SECP256R1 {
		t.Errorf("Bundle.Curve = %v, want CURVE_SECP256R1", got.Curve)
	}
	if got.Algo != bnv1.Algo_ALGO_ECDSA {
		t.Errorf("Bundle.Algo = %v, want ALGO_ECDSA", got.Algo)
	}
	if got.Source != "dnssec" {
		t.Errorf("Bundle.Source = %q, want %q", got.Source, "dnssec")
	}
	if len(got.Signatures) != 3 {
		t.Errorf("Bundle.Signatures = %d, want 3", len(got.Signatures))
	}
	if got.PubkeyMetadata["zone"] != "example.com." {
		t.Errorf("Bundle.PubkeyMetadata[zone] = %q, want %q", got.PubkeyMetadata["zone"], "example.com.")
	}
}

func TestPubkeyBuffer_KeysIsolated(t *testing.T) {
	rec := &recorder{}
	buf := NewPubkeyBuffer(2, time.Second, rec.flush)

	pkA, pkB := []byte("A"), []byte("B")
	now := time.Unix(0, 0)

	_ = buf.Add(now, mkEntry(pkA, mkSig(1)))
	_ = buf.Add(now, mkEntry(pkB, mkSig(2)))
	if got := len(rec.bundles); got != 0 {
		t.Fatalf("got %d bundles, want 0 — buffers conflated", got)
	}

	_ = buf.Add(now, mkEntry(pkA, mkSig(3)))
	if got := len(rec.bundles); got != 1 {
		t.Fatalf("got %d bundles, want 1", got)
	}
	if !bytes.Equal(rec.bundles[0].Pubkey, pkA) {
		t.Errorf("flushed wrong pubkey: %x, want %x", rec.bundles[0].Pubkey, pkA)
	}
}

func TestPubkeyBuffer_IdleFlush(t *testing.T) {
	rec := &recorder{}
	idle := 5 * time.Second
	buf := NewPubkeyBuffer(128, idle, rec.flush)

	pkCold, pkHot := []byte("cold"), []byte("hot")
	t0 := time.Unix(1000, 0)

	_ = buf.Add(t0, mkEntry(pkCold, mkSig(1)))
	_ = buf.Add(t0.Add(4*time.Second), mkEntry(pkHot, mkSig(2)))

	if err := buf.FlushIdle(t0.Add(6 * time.Second)); err != nil {
		t.Fatal(err)
	}
	if got := len(rec.bundles); got != 1 {
		t.Fatalf("got %d bundles, want 1 (only cold)", got)
	}
	if !bytes.Equal(rec.bundles[0].Pubkey, pkCold) {
		t.Errorf("flushed wrong pubkey: %x, want %x", rec.bundles[0].Pubkey, pkCold)
	}
}

func TestPubkeyBuffer_FlushAll(t *testing.T) {
	rec := &recorder{}
	buf := NewPubkeyBuffer(128, time.Hour, rec.flush)

	pkA, pkB := []byte("A"), []byte("B")
	now := time.Unix(0, 0)
	_ = buf.Add(now, mkEntry(pkA, mkSig(1)))
	_ = buf.Add(now, mkEntry(pkB, mkSig(2)))
	_ = buf.Add(now, mkEntry(pkB, mkSig(3)))

	if err := buf.FlushAll(); err != nil {
		t.Fatal(err)
	}
	if got := len(rec.bundles); got != 2 {
		t.Fatalf("got %d bundles, want 2", got)
	}

	if err := buf.FlushAll(); err != nil {
		t.Fatal(err)
	}
	if got := len(rec.bundles); got != 2 {
		t.Fatalf("second FlushAll added bundles: %d", got)
	}
}

func TestPubkeyBuffer_PropagatesFlushError(t *testing.T) {
	rec := &recorder{err: errors.New("submit failed")}
	buf := NewPubkeyBuffer(1, time.Second, rec.flush)

	err := buf.Add(time.Unix(0, 0), mkEntry([]byte("k"), mkSig(1)))
	if err == nil {
		t.Fatal("expected error to surface, got nil")
	}
}
