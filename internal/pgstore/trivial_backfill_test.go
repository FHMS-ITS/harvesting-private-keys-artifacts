package pgstore_test

import (
	"bytes"
	"context"
	"testing"

	"bn/internal/pgstore"
	"bn/internal/testsig"
	v1 "bn/schemas/gen/go/biased_nonces/v1"
)

func TestRecordTrivialBreakFlipsAndRecordsClass(t *testing.T) {
	resetSigsAndKeys(t)
	registerSource(t, "bitcoin", false)
	s := newBareStore()
	ctx := context.Background()

	keyed := testsig.ECDSANonceKey(t, 0x7A11, 4242, 9)
	keyID, err := s.GetOrCreateKeyID(ctx, keyed.Pubkey, v1.Curve_CURVE_SECP256K1, v1.Algo_ALGO_ECDSA)
	if err != nil {
		t.Fatalf("GetOrCreateKeyID: %v", err)
	}
	if _, recovered, err := ingestAndDrain(t, s, ctx, pgstore.IngestUpdate{
		Pubkey: keyed.Pubkey, KeyID: keyID, Source: "bitcoin",
		Curve: v1.Curve_CURVE_SECP256K1, Algo: v1.Algo_ALGO_ECDSA,
		Sigs: []pgstore.SigInsert{{R: keyed.Sig.R, S: keyed.Sig.S, MsgHash: keyed.Sig.MsgHash, IngestSeq: 1}},
	}); err != nil {
		t.Fatalf("ApplyIngest: %v", err)
	} else if recovered {
		t.Fatal("ingest broke the key; the backfill must be what breaks it")
	}
	if _, _, status, _ := keyRowFor(t, keyed.Pubkey, "bitcoin"); status != 1 {
		t.Fatalf("pre-backfill key status = %d, want 1 (ACTIVE)", status)
	}

	broke, err := s.RecordTrivialBreak(ctx, pgstore.ClassKEqualQx,
		v1.Curve_CURVE_SECP256K1, v1.Algo_ALGO_ECDSA, keyed.Pubkey, "bitcoin",
		keyed.Priv, []pgstore.SignatureRef{{R: keyed.Sig.R, MsgHash: keyed.Sig.MsgHash}})
	if err != nil {
		t.Fatalf("RecordTrivialBreak: %v", err)
	}
	if !broke {
		t.Fatal("RecordTrivialBreak reported no break for an ACTIVE key")
	}
	_, _, status, priv := keyRowFor(t, keyed.Pubkey, "bitcoin")
	if status != 2 {
		t.Errorf("key status = %d after backfill, want 2 (BROKEN)", status)
	}
	if !bytes.Equal(priv, keyed.Priv) {
		t.Errorf("recovered key = %x, want %x", priv, keyed.Priv)
	}
	if got := keyBreakClasses(t, keyed.Pubkey); !eqInts(got, []int{7}) {
		t.Errorf("key_break_class = %v, want [7] (k_eq_qx)", got)
	}
	replay := keyBreakReplay(t, keyed.Pubkey, 7)
	if sigs, ok := replay["signatures"].([]any); !ok || len(sigs) == 0 {
		t.Errorf("class-7 replay blob has no reproducing signature: %v", replay["signatures"])
	}

	broke, err = s.RecordTrivialBreak(ctx, pgstore.ClassKEqualQx,
		v1.Curve_CURVE_SECP256K1, v1.Algo_ALGO_ECDSA, keyed.Pubkey, "bitcoin",
		keyed.Priv, []pgstore.SignatureRef{{R: keyed.Sig.R, MsgHash: keyed.Sig.MsgHash}})
	if err != nil {
		t.Fatalf("RecordTrivialBreak (re-run): %v", err)
	}
	if broke {
		t.Error("RecordTrivialBreak reported a second break for an already-broken key")
	}
	if got := keyBreakClasses(t, keyed.Pubkey); !eqInts(got, []int{7}) {
		t.Errorf("key_break_class after re-run = %v, want [7] (no duplicate)", got)
	}
}

func TestRecordTrivialBreakAccumulatesOnAlreadyBrokenKey(t *testing.T) {
	resetSigsAndKeys(t)
	registerSource(t, "bitcoin", false)
	s := newBareStore()
	ctx := context.Background()

	const d = 0x7A30
	keyed := testsig.ECDSANonceKey(t, d, d, 7)
	keyID, err := s.GetOrCreateKeyID(ctx, keyed.Pubkey, v1.Curve_CURVE_SECP256K1, v1.Algo_ALGO_ECDSA)
	if err != nil {
		t.Fatalf("GetOrCreateKeyID: %v", err)
	}
	if _, recovered, err := ingestAndDrain(t, s, ctx, pgstore.IngestUpdate{
		Pubkey: keyed.Pubkey, KeyID: keyID, Source: "bitcoin",
		Curve: v1.Curve_CURVE_SECP256K1, Algo: v1.Algo_ALGO_ECDSA,
		Sigs:             []pgstore.SigInsert{{R: keyed.Sig.R, S: keyed.Sig.S, MsgHash: keyed.Sig.MsgHash, IngestSeq: 1}},
		Recovered:        keyed.Priv,
		RecoveredCause:   pgstore.CauseKEqualD,
		ExhibitedClasses: []pgstore.ClassFinding{{Class: pgstore.ClassKEqualD, Sigs: []pgstore.SignatureRef{{R: keyed.Sig.R, MsgHash: keyed.Sig.MsgHash}}}},
	}); err != nil || !recovered {
		t.Fatalf("pre-break ingest = (recovered=%v, err=%v), want (true, nil)", recovered, err)
	}

	broke, err := s.RecordTrivialBreak(ctx, pgstore.ClassKEqualQy,
		v1.Curve_CURVE_SECP256K1, v1.Algo_ALGO_ECDSA, keyed.Pubkey, "bitcoin",
		keyed.Priv, []pgstore.SignatureRef{{R: keyed.Sig.R, MsgHash: keyed.Sig.MsgHash}})
	if err != nil {
		t.Fatalf("RecordTrivialBreak: %v", err)
	}
	if broke {
		t.Error("RecordTrivialBreak reported a break for an already-broken key")
	}
	if got := keyBreakClasses(t, keyed.Pubkey); !eqInts(got, []int{3, 8}) {
		t.Errorf("key_break_class = %v, want [3 8] (k_eq_qy accumulated onto k_eq_d)", got)
	}
}

func TestRecordTrivialBreakRejectsReuseClass(t *testing.T) {
	s := newBareStore()
	ctx := context.Background()
	keyed := testsig.ECDSANonceKey(t, 0x7A40, 5, 3)
	if _, err := s.RecordTrivialBreak(ctx, pgstore.ClassCrossKeyReuse,
		v1.Curve_CURVE_SECP256K1, v1.Algo_ALGO_ECDSA, keyed.Pubkey, "bitcoin",
		keyed.Priv, []pgstore.SignatureRef{{R: keyed.Sig.R, MsgHash: keyed.Sig.MsgHash}}); err == nil {
		t.Fatal("RecordTrivialBreak accepted a cross-key-reuse class, want an error")
	}
}

func TestStreamPubkeysAndRange(t *testing.T) {
	resetSigsAndKeys(t)
	s := newBareStore()
	ctx := context.Background()

	specs := []struct {
		curve v1.Curve
		algo  v1.Algo
		pk    []byte
	}{
		{v1.Curve_CURVE_SECP256K1, v1.Algo_ALGO_ECDSA, testsig.ECDSANonceKey(t, 0x11, 3, 4).Pubkey},
		{v1.Curve_CURVE_SECP256K1, v1.Algo_ALGO_ECDSA, testsig.ECDSANonceKey(t, 0x22, 5, 6).Pubkey},
		{v1.Curve_CURVE_EDWARDS25519, v1.Algo_ALGO_EDDSA, testsig.EdDSANonceKey(t, 0x33, 7, 8).Pubkey},
	}
	ids := make([]int64, len(specs))
	for i, sp := range specs {
		id, err := s.GetOrCreateKeyID(ctx, sp.pk, sp.curve, sp.algo)
		if err != nil {
			t.Fatalf("GetOrCreateKeyID[%d]: %v", i, err)
		}
		ids[i] = id
	}

	lo, hi, ok, err := s.PubkeyKeyIDRange(ctx)
	if err != nil {
		t.Fatalf("PubkeyKeyIDRange: %v", err)
	}
	if !ok {
		t.Fatal("PubkeyKeyIDRange ok=false with 3 seeded keys")
	}
	if lo != ids[0] || hi != ids[len(ids)-1] {
		t.Errorf("range = [%d,%d], want [%d,%d]", lo, hi, ids[0], ids[len(ids)-1])
	}

	type row struct {
		curve  v1.Curve
		algo   v1.Algo
		pubkey []byte
	}
	got := map[int64]row{}
	if err := s.StreamPubkeys(ctx, lo, hi+1, func(keyID int64, curve v1.Curve, algo v1.Algo, pubkey []byte) error {
		got[keyID] = row{curve, algo, append([]byte(nil), pubkey...)}
		return nil
	}); err != nil {
		t.Fatalf("StreamPubkeys (full): %v", err)
	}
	if len(got) != 3 {
		t.Fatalf("streamed %d rows, want 3", len(got))
	}
	for i, sp := range specs {
		g := got[ids[i]]
		if g.curve != sp.curve || g.algo != sp.algo || !bytes.Equal(g.pubkey, sp.pk) {
			t.Errorf("row key_id=%d = (curve=%d algo=%d pk=%x), want (curve=%d algo=%d pk=%x)",
				ids[i], g.curve, g.algo, g.pubkey, sp.curve, sp.algo, sp.pk)
		}
	}

	var only []int64
	if err := s.StreamPubkeys(ctx, ids[1], ids[2], func(keyID int64, _ v1.Curve, _ v1.Algo, _ []byte) error {
		only = append(only, keyID)
		return nil
	}); err != nil {
		t.Fatalf("StreamPubkeys (sub-range): %v", err)
	}
	if len(only) != 1 || only[0] != ids[1] {
		t.Errorf("sub-range streamed %v, want [%d]", only, ids[1])
	}

	if _, err := pool.Exec(ctx, "ANALYZE bn.pubkeys"); err != nil {
		t.Fatalf("ANALYZE bn.pubkeys: %v", err)
	}
	n, ok, err := s.EstimatedPubkeyCount(ctx)
	if err != nil {
		t.Fatalf("EstimatedPubkeyCount: %v", err)
	}
	if !ok || n < 1 {
		t.Errorf("EstimatedPubkeyCount = (%d, ok=%v) after ANALYZE, want a positive estimate", n, ok)
	}
}

func TestRefetchTrivialSigsPerSource(t *testing.T) {
	resetSigsAndKeys(t)
	registerSource(t, "bitcoin", false)
	registerSource(t, "ethereum", false)
	s := newBareStore()
	ctx := context.Background()

	sigBTC := testsig.ECDSANonceKey(t, 0x7C01, 5, 11)
	sigETH := testsig.ECDSANonceKey(t, 0x7C01, 5, 12)
	if !bytes.Equal(sigBTC.Sig.R, sigETH.Sig.R) {
		t.Fatal("same key + same nonce should share r")
	}
	keyID, err := s.GetOrCreateKeyID(ctx, sigBTC.Pubkey, v1.Curve_CURVE_SECP256K1, v1.Algo_ALGO_ECDSA)
	if err != nil {
		t.Fatalf("GetOrCreateKeyID: %v", err)
	}
	for _, in := range []struct {
		source string
		sig    testsig.Keyed
	}{{"bitcoin", sigBTC}, {"ethereum", sigETH}} {
		if _, _, err := ingestAndDrain(t, s, ctx, pgstore.IngestUpdate{
			Pubkey: sigBTC.Pubkey, KeyID: keyID, Source: in.source,
			Curve: v1.Curve_CURVE_SECP256K1, Algo: v1.Algo_ALGO_ECDSA,
			Sigs: []pgstore.SigInsert{{R: in.sig.Sig.R, S: in.sig.Sig.S, MsgHash: in.sig.Sig.MsgHash, IngestSeq: 1}},
		}); err != nil {
			t.Fatalf("store sig (%s): %v", in.source, err)
		}
	}

	got, err := s.RefetchTrivialSigsPerSource(ctx, keyID, sigBTC.Sig.R)
	if err != nil {
		t.Fatalf("RefetchTrivialSigsPerSource: %v", err)
	}
	bySource := map[string]pgstore.TrivialSourceSig{}
	for _, g := range got {
		bySource[g.Source] = g
	}
	if len(bySource) != 2 {
		t.Fatalf("got %d sources, want 2 (bitcoin, ethereum): %+v", len(bySource), got)
	}
	if !bytes.Equal(bySource["bitcoin"].S, sigBTC.Sig.S) || !bytes.Equal(bySource["bitcoin"].MsgHash, sigBTC.Sig.MsgHash) {
		t.Errorf("bitcoin representative = (s=%x, h=%x), want (%x, %x)", bySource["bitcoin"].S, bySource["bitcoin"].MsgHash, sigBTC.Sig.S, sigBTC.Sig.MsgHash)
	}
	if !bytes.Equal(bySource["ethereum"].S, sigETH.Sig.S) || !bytes.Equal(bySource["ethereum"].MsgHash, sigETH.Sig.MsgHash) {
		t.Errorf("ethereum representative = (s=%x, h=%x), want (%x, %x)", bySource["ethereum"].S, bySource["ethereum"].MsgHash, sigETH.Sig.S, sigETH.Sig.MsgHash)
	}

	if _, err := s.RefetchTrivialSigsPerSource(ctx, keyID, []byte("nonexistent-r")); err == nil {
		t.Error("RefetchTrivialSigsPerSource for a missing (key_id, r) returned no error")
	}
}

func TestStreamPartitionWithHashAndRefetchKH(t *testing.T) {
	resetSigsAndKeys(t)
	registerSource(t, "bitcoin", false)
	s := newBareStore()
	ctx := context.Background()

	keyed := testsig.ECDSANonceKey(t, 0x7B01, 42, 99)
	keyID, err := s.GetOrCreateKeyID(ctx, keyed.Pubkey, v1.Curve_CURVE_SECP256K1, v1.Algo_ALGO_ECDSA)
	if err != nil {
		t.Fatalf("GetOrCreateKeyID: %v", err)
	}
	if _, _, err := ingestAndDrain(t, s, ctx, pgstore.IngestUpdate{
		Pubkey: keyed.Pubkey, KeyID: keyID, Source: "bitcoin",
		Curve: v1.Curve_CURVE_SECP256K1, Algo: v1.Algo_ALGO_ECDSA,
		Sigs: []pgstore.SigInsert{{R: keyed.Sig.R, S: keyed.Sig.S, MsgHash: keyed.Sig.MsgHash, IngestSeq: 1}},
	}); err != nil {
		t.Fatalf("store sig: %v", err)
	}

	parts, err := s.SignaturePartitions(ctx)
	if err != nil {
		t.Fatalf("SignaturePartitions: %v", err)
	}
	var gotHash []byte
	for _, p := range parts {
		if err := s.StreamPartitionWithHash(ctx, p, func(kid int64, r, msgHash []byte) error {
			if kid == keyID && bytes.Equal(r, keyed.Sig.R) {
				gotHash = append([]byte(nil), msgHash...)
			}
			return nil
		}); err != nil {
			t.Fatalf("StreamPartitionWithHash %s: %v", p, err)
		}
	}
	if !bytes.Equal(gotHash, keyed.Sig.MsgHash) {
		t.Errorf("StreamPartitionWithHash msg_hash = %x, want %x", gotHash, keyed.Sig.MsgHash)
	}

	sSig, source, err := s.RefetchKEqualsHSig(ctx, keyID, keyed.Sig.R, keyed.Sig.MsgHash)
	if err != nil {
		t.Fatalf("RefetchKEqualsHSig: %v", err)
	}
	if !bytes.Equal(sSig, keyed.Sig.S) || source != "bitcoin" {
		t.Errorf("RefetchKEqualsHSig = (s=%x, src=%s), want (%x, bitcoin)", sSig, source, keyed.Sig.S)
	}

	if _, _, err := s.RefetchKEqualsHSig(ctx, keyID, keyed.Sig.R, []byte("not-the-hash")); err == nil {
		t.Error("RefetchKEqualsHSig for a missing identity returned no error")
	}
}
