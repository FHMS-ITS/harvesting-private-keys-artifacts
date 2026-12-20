package pgstore_test

import (
	"bytes"
	"context"
	"sort"
	"testing"

	"bn/internal/pgstore"
	"bn/internal/smallnonce"
	"bn/internal/testsig"
	v1 "bn/schemas/gen/go/biased_nonces/v1"
)

func classSources(t *testing.T, pubkey []byte) []string {
	t.Helper()
	rows, err := pool.Query(context.Background(),
		`SELECT source FROM bn.key_break_class WHERE pubkey=$1 AND class=9 ORDER BY source`, pubkey)
	if err != nil {
		t.Fatalf("query class-9 sources: %v", err)
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var s string
		if err := rows.Scan(&s); err != nil {
			t.Fatalf("scan source: %v", err)
		}
		out = append(out, s)
	}
	if err := rows.Err(); err != nil {
		t.Fatalf("iterate sources: %v", err)
	}
	return out
}

func TestRecordSmallPrivatekeyBreakPerSourceExcludesPooled(t *testing.T) {
	resetSigsAndKeys(t)
	registerSource(t, "bitcoin", false)
	registerSource(t, "eth-mainnet", false)
	s := newBareStore()
	s.UseSmallPrivatekey(smallnonce.PubkeyProbeKeyFunc(), smallnonce.SmallPrivatekeyRecoverFunc())
	ctx := context.Background()

	small := testsig.ECDSANonceKey(t, 7, int64(0x1_0000_0007), 11)
	keyID, err := s.GetOrCreateKeyID(ctx, small.Pubkey, v1.Curve_CURVE_SECP256K1, v1.Algo_ALGO_ECDSA)
	if err != nil {
		t.Fatalf("GetOrCreateKeyID: %v", err)
	}
	for i, src := range []string{"bitcoin", "eth-mainnet"} {
		if _, _, err := ingestAndDrain(t, s, ctx, pgstore.IngestUpdate{
			Pubkey: small.Pubkey, KeyID: keyID, Source: src,
			Curve: v1.Curve_CURVE_SECP256K1, Algo: v1.Algo_ALGO_ECDSA,
			Sigs: []pgstore.SigInsert{{R: small.Sig.R, S: small.Sig.S, MsgHash: small.Sig.MsgHash, IngestSeq: int64(i + 1)}},
		}); err != nil {
			t.Fatalf("ingest %s: %v", src, err)
		}
	}

	broke, nSources, err := s.RecordSmallPrivatekeyBreak(ctx, v1.Curve_CURVE_SECP256K1, v1.Algo_ALGO_ECDSA, small.Pubkey, 7)
	if err != nil {
		t.Fatalf("RecordSmallPrivatekeyBreak: %v", err)
	}
	if !broke || nSources != 2 {
		t.Fatalf("RecordSmallPrivatekeyBreak = (broke=%v, nSources=%d), want (true, 2)", broke, nSources)
	}
	for _, src := range []string{"bitcoin", "eth-mainnet"} {
		_, _, status, priv := keyRowFor(t, small.Pubkey, src)
		if status != 2 {
			t.Errorf("source %s status = %d, want 2 (BROKEN)", src, status)
		}
		if !bytes.Equal(priv, small.Priv) {
			t.Errorf("source %s recovered key = %x, want %x", src, priv, small.Priv)
		}
	}
	if got := classSources(t, small.Pubkey); !equalStrs(got, []string{"bitcoin", "eth-mainnet"}) {
		t.Errorf("class-9 sources = %v, want [bitcoin eth-mainnet] (no @pooled)", got)
	}

	broke2, nSources2, err := s.RecordSmallPrivatekeyBreak(ctx, v1.Curve_CURVE_SECP256K1, v1.Algo_ALGO_ECDSA, small.Pubkey, 7)
	if err != nil {
		t.Fatalf("RecordSmallPrivatekeyBreak re-run: %v", err)
	}
	if broke2 || nSources2 != 2 {
		t.Errorf("re-run = (broke=%v, nSources=%d), want (false, 2)", broke2, nSources2)
	}
	if got := classSources(t, small.Pubkey); !equalStrs(got, []string{"bitcoin", "eth-mainnet"}) {
		t.Errorf("class-9 sources after re-run = %v, want [bitcoin eth-mainnet] (no duplicates)", got)
	}
}

func TestRecordSmallPrivatekeyBreakOrphanSkipped(t *testing.T) {
	resetSigsAndKeys(t)
	s := newBareStore()
	s.UseSmallPrivatekey(smallnonce.PubkeyProbeKeyFunc(), smallnonce.SmallPrivatekeyRecoverFunc())
	ctx := context.Background()

	small := testsig.ECDSANonceKey(t, 9, int64(0x1_0000_0009), 13)
	if _, err := s.GetOrCreateKeyID(ctx, small.Pubkey, v1.Curve_CURVE_SECP256K1, v1.Algo_ALGO_ECDSA); err != nil {
		t.Fatalf("GetOrCreateKeyID: %v", err)
	}
	broke, nSources, err := s.RecordSmallPrivatekeyBreak(ctx, v1.Curve_CURVE_SECP256K1, v1.Algo_ALGO_ECDSA, small.Pubkey, 9)
	if err != nil {
		t.Fatalf("RecordSmallPrivatekeyBreak on orphan = error %v, want skip (no abort)", err)
	}
	if broke || nSources != 0 {
		t.Errorf("orphan = (broke=%v, nSources=%d), want (false, 0)", broke, nSources)
	}
	if got := classSources(t, small.Pubkey); len(got) != 0 {
		t.Errorf("class-9 sources for orphan = %v, want [] (nothing recorded)", got)
	}
}

func TestRecordSmallPrivatekeyBreakWrongScalarFailsLoud(t *testing.T) {
	resetSigsAndKeys(t)
	registerSource(t, "bitcoin", false)
	s := newBareStore()
	s.UseSmallPrivatekey(smallnonce.PubkeyProbeKeyFunc(), smallnonce.SmallPrivatekeyRecoverFunc())
	ctx := context.Background()

	small := testsig.ECDSANonceKey(t, 7, int64(0x1_0000_0007), 11)
	keyID, err := s.GetOrCreateKeyID(ctx, small.Pubkey, v1.Curve_CURVE_SECP256K1, v1.Algo_ALGO_ECDSA)
	if err != nil {
		t.Fatalf("GetOrCreateKeyID: %v", err)
	}
	if _, _, err := ingestAndDrain(t, s, ctx, pgstore.IngestUpdate{
		Pubkey: small.Pubkey, KeyID: keyID, Source: "bitcoin",
		Curve: v1.Curve_CURVE_SECP256K1, Algo: v1.Algo_ALGO_ECDSA,
		Sigs: []pgstore.SigInsert{{R: small.Sig.R, S: small.Sig.S, MsgHash: small.Sig.MsgHash, IngestSeq: 1}},
	}); err != nil {
		t.Fatalf("ingest: %v", err)
	}
	if _, _, err := s.RecordSmallPrivatekeyBreak(ctx, v1.Curve_CURVE_SECP256K1, v1.Algo_ALGO_ECDSA, small.Pubkey, 999); err == nil {
		t.Fatalf("RecordSmallPrivatekeyBreak with a non-recovering scalar = nil, want fail-loud")
	}
}

func TestStreamPubkeyCtidRangeCoversHeap(t *testing.T) {
	resetSigsAndKeys(t)
	s := newBareStore()
	ctx := context.Background()

	type meta struct {
		curve  v1.Curve
		algo   v1.Algo
		pubkey []byte
	}
	want := map[int64]meta{}
	seeds := []meta{
		{v1.Curve_CURVE_SECP256K1, v1.Algo_ALGO_ECDSA, []byte{0x02, 0x01, 0xAA}},
		{v1.Curve_CURVE_SECP256K1, v1.Algo_ALGO_SCHNORR, []byte{0x11, 0x02, 0xBB}},
		{v1.Curve_CURVE_EDWARDS25519, v1.Algo_ALGO_EDDSA, []byte{0x22, 0x03, 0xCC}},
		{v1.Curve_CURVE_SECP256R1, v1.Algo_ALGO_ECDSA, []byte{0x03, 0x04, 0xDD}},
		{v1.Curve_CURVE_SECP256K1, v1.Algo_ALGO_ECDSA, []byte{0x02, 0x05, 0xEE}},
	}
	for _, m := range seeds {
		keyID, err := s.GetOrCreateKeyID(ctx, m.pubkey, m.curve, m.algo)
		if err != nil {
			t.Fatalf("GetOrCreateKeyID: %v", err)
		}
		want[keyID] = m
	}

	if rp, err := s.PubkeyRelPages(ctx); err != nil {
		t.Fatalf("PubkeyRelPages: %v", err)
	} else if rp < 1 {
		t.Fatalf("PubkeyRelPages = %d, want >= 1 (the <1 guard)", rp)
	}

	collect := func(lo, hi int64) map[int64]meta {
		got := map[int64]meta{}
		if err := s.StreamPubkeyCtidRange(ctx, lo, hi, func(keyID int64, curve v1.Curve, algo v1.Algo, pubkey []byte) error {
			if _, dup := got[keyID]; dup {
				t.Errorf("key_id %d visited twice in range [%d,%d)", keyID, lo, hi)
			}
			pk := make([]byte, len(pubkey))
			copy(pk, pubkey)
			got[keyID] = meta{curve, algo, pk}
			return nil
		}); err != nil {
			t.Fatalf("StreamPubkeyCtidRange [%d,%d): %v", lo, hi, err)
		}
		return got
	}

	sameSet := func(label string, got map[int64]meta) {
		if len(got) != len(want) {
			t.Fatalf("%s: %d rows, want %d", label, len(got), len(want))
		}
		for id, w := range want {
			g, ok := got[id]
			if !ok {
				t.Errorf("%s: key_id %d missing", label, id)
				continue
			}
			if g.curve != w.curve || g.algo != w.algo || !bytes.Equal(g.pubkey, w.pubkey) {
				t.Errorf("%s: key_id %d = (%d,%d,%x), want (%d,%d,%x)", label, id, g.curve, g.algo, g.pubkey, w.curve, w.algo, w.pubkey)
			}
		}
	}

	sameSet("full [0,-1)", collect(0, -1))

	lowHalf := collect(0, 1)
	tail := collect(1, -1)
	union := map[int64]meta{}
	for id, m := range lowHalf {
		union[id] = m
	}
	for id, m := range tail {
		if _, dup := union[id]; dup {
			t.Errorf("key_id %d appears in BOTH [0,1) and [1,-1) — overlapping shards", id)
		}
		union[id] = m
	}
	sameSet("tiled [0,1) ∪ [1,-1)", union)
}

func equalStrs(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	ac := append([]string(nil), a...)
	bc := append([]string(nil), b...)
	sort.Strings(ac)
	sort.Strings(bc)
	for i := range ac {
		if ac[i] != bc[i] {
			return false
		}
	}
	return true
}
