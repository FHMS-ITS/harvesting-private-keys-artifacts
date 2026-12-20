package pgstore_test

import (
	"bytes"
	"context"
	"testing"

	"bn/internal/pgstore"
	"bn/internal/testsig"
	v1 "bn/schemas/gen/go/biased_nonces/v1"
)

func resetSigs(t *testing.T) {
	t.Helper()
	ctx := context.Background()
	for _, tbl := range []string{"bn.signatures", "bn.pubkeys"} {
		if _, err := pool.Exec(ctx, "TRUNCATE "+tbl+" CASCADE"); err != nil {
			t.Fatalf("reset %s: %v", tbl, err)
		}
	}
}

func keyIDFor(t *testing.T, pubkey []byte) int64 {
	t.Helper()
	var id int64
	if err := pool.QueryRow(context.Background(),
		"SELECT key_id FROM bn.pubkeys WHERE pubkey=$1", pubkey).Scan(&id); err != nil {
		t.Fatalf("keyIDFor: %v", err)
	}
	return id
}

func TestGetOrCreateKeyIDIsIdempotent(t *testing.T) {
	resetSigs(t)
	s := newBareStore()
	ctx := context.Background()
	pubkey := []byte("pubkey-getorcreate")

	first, err := s.GetOrCreateKeyID(ctx, pubkey, v1.Curve_CURVE_SECP256K1, v1.Algo_ALGO_ECDSA)
	if err != nil {
		t.Fatalf("first GetOrCreateKeyID: %v", err)
	}
	if first <= 0 {
		t.Fatalf("key_id = %d, want a positive identity value", first)
	}
	if got := keyIDFor(t, pubkey); got != first {
		t.Fatalf("stored key_id = %d, want %d", got, first)
	}

	second, err := s.GetOrCreateKeyID(ctx, pubkey, v1.Curve_CURVE_SECP256K1, v1.Algo_ALGO_ECDSA)
	if err != nil {
		t.Fatalf("second GetOrCreateKeyID: %v", err)
	}
	if second != first {
		t.Fatalf("second key_id = %d, want %d (idempotent)", second, first)
	}

	var rows int
	if err := pool.QueryRow(ctx, "SELECT count(*) FROM bn.pubkeys WHERE pubkey=$1", pubkey).Scan(&rows); err != nil {
		t.Fatalf("count pubkeys: %v", err)
	}
	if rows != 1 {
		t.Fatalf("bn.pubkeys rows = %d, want 1 (no duplicate insert)", rows)
	}
}

func TestGetOrCreateKeyIDRejectsCurveAlgoMismatch(t *testing.T) {
	resetSigs(t)
	s := newBareStore()
	ctx := context.Background()
	pubkey := []byte("pubkey-mismatch")

	if _, err := s.GetOrCreateKeyID(ctx, pubkey, v1.Curve_CURVE_SECP256K1, v1.Algo_ALGO_ECDSA); err != nil {
		t.Fatalf("seed GetOrCreateKeyID: %v", err)
	}
	if _, err := s.GetOrCreateKeyID(ctx, pubkey, v1.Curve_CURVE_SECP256R1, v1.Algo_ALGO_ECDSA); err == nil {
		t.Fatal("expected error on curve mismatch, got nil")
	}
	if _, err := s.GetOrCreateKeyID(ctx, pubkey, v1.Curve_CURVE_SECP256K1, v1.Algo_ALGO_SCHNORR); err == nil {
		t.Fatal("expected error on algo mismatch, got nil")
	}
}

func seedSig(t *testing.T, keyID int64, r, s, msgHash []byte, source string, ingestSeq int64) {
	t.Helper()
	if _, err := pool.Exec(context.Background(), `
		INSERT INTO bn.signatures (key_id, r, s, msg_hash, source, ingest_seq)
		VALUES ($1,$2,$3,$4,$5,$6)`,
		keyID, r, s, msgHash, source, ingestSeq); err != nil {
		t.Fatalf("seedSig: %v", err)
	}
}

func distinctSig(t *testing.T, seq int64) pgstore.SigInsert {
	t.Helper()
	s := testsig.ECDSA(t, 1)[0]
	return pgstore.SigInsert{R: s.R, S: s.S, MsgHash: s.MsgHash, IngestSeq: seq}
}

func distinctSigs(t *testing.T, n int, base int64) []pgstore.SigInsert {
	t.Helper()
	sigs := testsig.ECDSA(t, n)
	out := make([]pgstore.SigInsert, n)
	for i, s := range sigs {
		out[i] = pgstore.SigInsert{R: s.R, S: s.S, MsgHash: s.MsgHash, IngestSeq: base + int64(i)}
	}
	return out
}

func sigKeyState(t *testing.T, keyID int64) (rows int64) {
	t.Helper()
	if err := pool.QueryRow(context.Background(),
		"SELECT count(*) FROM bn.signatures WHERE key_id=$1", keyID).Scan(&rows); err != nil {
		t.Fatalf("sigKeyState: %v", err)
	}
	return
}

func TestApplyIngestDeltaCountsNewSignatures(t *testing.T) {
	resetSigsAndKeys(t)
	s := newBareStore()
	ctx := context.Background()
	pubkey := []byte("pubkey-delta-fresh")
	keyID, err := s.GetOrCreateKeyID(ctx, pubkey, v1.Curve_CURVE_SECP256K1, v1.Algo_ALGO_ECDSA)
	if err != nil {
		t.Fatalf("GetOrCreateKeyID: %v", err)
	}

	if _, _, err := ingestAndDrain(t, s, ctx, pgstore.IngestUpdate{
		Pubkey: pubkey, KeyID: keyID, Source: testSource,
		Curve: v1.Curve_CURVE_SECP256K1, Algo: v1.Algo_ALGO_ECDSA,
		Sigs: distinctSigs(t, 3, 100),
	}); err != nil {
		t.Fatalf("ApplyIngest: %v", err)
	}
	if count, _, _, _ := keyRowFor(t, pubkey, testSource); count != 3 {
		t.Fatalf("signature_count = %d, want 3 (delta of 3 new sigs)", count)
	}
	if rows := sigKeyState(t, keyID); rows != 3 {
		t.Fatalf("bn.signatures rows = %d, want 3", rows)
	}
}

func TestApplyIngestWithinBundleDuplicateCountedOnce(t *testing.T) {
	resetSigsAndKeys(t)
	s := newBareStore()
	ctx := context.Background()
	pubkey := []byte("pubkey-within-dup")
	keyID, err := s.GetOrCreateKeyID(ctx, pubkey, v1.Curve_CURVE_SECP256K1, v1.Algo_ALGO_ECDSA)
	if err != nil {
		t.Fatalf("GetOrCreateKeyID: %v", err)
	}
	a := distinctSig(t, 100)
	dup := a
	dup.IngestSeq = 101
	b := distinctSig(t, 102)

	if _, _, err := ingestAndDrain(t, s, ctx, pgstore.IngestUpdate{
		Pubkey: pubkey, KeyID: keyID, Source: testSource,
		Curve: v1.Curve_CURVE_SECP256K1, Algo: v1.Algo_ALGO_ECDSA,
		Sigs: []pgstore.SigInsert{a, dup, b},
	}); err != nil {
		t.Fatalf("ApplyIngest: %v", err)
	}
	if count, _, _, _ := keyRowFor(t, pubkey, testSource); count != 2 {
		t.Fatalf("signature_count = %d, want 2 (the within-bundle dup counts once)", count)
	}
}

func TestApplyIngestFullReplayThenAdvance(t *testing.T) {
	resetSigsAndKeys(t)
	s := newStore(t)
	ctx := context.Background()
	pubkey := []byte("pubkey-replay")
	seedParam(t, v1.Curve_CURVE_SECP256K1, v1.Algo_ALGO_ECDSA, 2)
	keyID, err := s.GetOrCreateKeyID(ctx, pubkey, v1.Curve_CURVE_SECP256K1, v1.Algo_ALGO_ECDSA)
	if err != nil {
		t.Fatalf("GetOrCreateKeyID: %v", err)
	}
	first := distinctSigs(t, 2, 100)
	u := pgstore.IngestUpdate{
		Pubkey: pubkey, KeyID: keyID, Source: testSource,
		Curve: v1.Curve_CURVE_SECP256K1, Algo: v1.Algo_ALGO_ECDSA, Sigs: first,
	}
	if _, _, err := ingestAndDrain(t, s, ctx, u); err != nil {
		t.Fatalf("first apply: %v", err)
	}
	count1, _, _, _ := keyRowFor(t, pubkey, testSource)
	outbox1 := dispatchedCount(t, pubkey)
	if count1 != 2 || outbox1 != 1 {
		t.Fatalf("after first apply count/outbox = %d/%d, want 2/1", count1, outbox1)
	}

	if _, _, err := ingestAndDrain(t, s, ctx, u); err != nil {
		t.Fatalf("replay apply: %v", err)
	}
	if count, _, _, _ := keyRowFor(t, pubkey, testSource); count != 2 {
		t.Fatalf("after replay count = %d, want 2 (delta 0, unchanged)", count)
	}
	if n := dispatchedCount(t, pubkey); n != 1 {
		t.Fatalf("after replay outbox = %d, want 1 (no re-emit)", n)
	}

	if _, _, err := ingestAndDrain(t, s, ctx, pgstore.IngestUpdate{
		Pubkey: pubkey, KeyID: keyID, Source: testSource,
		Curve: v1.Curve_CURVE_SECP256K1, Algo: v1.Algo_ALGO_ECDSA, Sigs: distinctSigs(t, 3, 200),
	}); err != nil {
		t.Fatalf("second distinct apply: %v", err)
	}
	if count, _, _, _ := keyRowFor(t, pubkey, testSource); count != 5 {
		t.Fatalf("after second bundle count = %d, want 5 (2 + 3 new)", count)
	}
}

func TestApplyIngestCrossSourceFirstWins(t *testing.T) {
	resetSigsAndKeys(t)
	s := newBareStore()
	ctx := context.Background()
	pubkey := []byte("pubkey-cross-source")
	keyID, err := s.GetOrCreateKeyID(ctx, pubkey, v1.Curve_CURVE_SECP256K1, v1.Algo_ALGO_ECDSA)
	if err != nil {
		t.Fatalf("GetOrCreateKeyID: %v", err)
	}
	shared := distinctSig(t, 100)

	if _, _, err := ingestAndDrain(t, s, ctx, pgstore.IngestUpdate{
		Pubkey: pubkey, KeyID: keyID, Source: "ethereum",
		Curve: v1.Curve_CURVE_SECP256K1, Algo: v1.Algo_ALGO_ECDSA,
		Sigs: []pgstore.SigInsert{shared, distinctSig(t, 101)},
	}); err != nil {
		t.Fatalf("source A apply: %v", err)
	}
	if count, _, _, _ := keyRowFor(t, pubkey, "ethereum"); count != 2 {
		t.Fatalf("ethereum count = %d, want 2", count)
	}

	sharedForB := shared
	sharedForB.IngestSeq = 200
	if _, _, err := ingestAndDrain(t, s, ctx, pgstore.IngestUpdate{
		Pubkey: pubkey, KeyID: keyID, Source: "gnosis",
		Curve: v1.Curve_CURVE_SECP256K1, Algo: v1.Algo_ALGO_ECDSA,
		Sigs: []pgstore.SigInsert{sharedForB, distinctSig(t, 201), distinctSig(t, 202)},
	}); err != nil {
		t.Fatalf("source B apply: %v", err)
	}
	if count, _, _, _ := keyRowFor(t, pubkey, "gnosis"); count != 2 {
		t.Fatalf("gnosis count = %d, want 2 (shared sig conflicted, first-write-wins to ethereum)", count)
	}
	var src string
	if err := pool.QueryRow(ctx,
		"SELECT source FROM bn.signatures WHERE key_id=$1 AND r=$2 AND msg_hash=$3",
		keyID, shared.R, shared.MsgHash).Scan(&src); err != nil {
		t.Fatalf("read shared sig source: %v", err)
	}
	if src != "ethereum" {
		t.Fatalf("shared sig source = %q, want ethereum (first-write-wins)", src)
	}
	if rows := sigKeyState(t, keyID); rows != 4 {
		t.Fatalf("pooled distinct = %d, want 4", rows)
	}
}

func TestApplyIngestRollsBackInsertOnError(t *testing.T) {
	resetSigsAndKeys(t)
	s := newBareStore()
	ctx := context.Background()
	pubkey := []byte("pubkey-rollback")
	keyID, err := s.GetOrCreateKeyID(ctx, pubkey, v1.Curve_CURVE_SECP256K1, v1.Algo_ALGO_ECDSA)
	if err != nil {
		t.Fatalf("GetOrCreateKeyID: %v", err)
	}

	_, _, err = ingestAndDrain(t, s, ctx, pgstore.IngestUpdate{
		Pubkey: pubkey, KeyID: keyID, Source: testSource,
		Curve: v1.Curve_CURVE_SECP256K1, Algo: v1.Algo_ALGO_ECDSA,
		Sigs:      distinctSigs(t, 3, 100),
		Recovered: []byte("k"), RecoveredCause: pgstore.RecoveryCause(99),
	})
	if err == nil {
		t.Fatal("expected ApplyIngest to error on invalid RecoveredCause")
	}
	if rows := sigKeyState(t, keyID); rows != 0 {
		t.Fatalf("bn.signatures rows = %d, want 0 (insert rolled back with the count)", rows)
	}
	var keyExists bool
	if err := pool.QueryRow(ctx,
		"SELECT exists(SELECT 1 FROM bn.keys WHERE pubkey=$1)", pubkey).Scan(&keyExists); err != nil {
		t.Fatalf("check key absent: %v", err)
	}
	if keyExists {
		t.Fatal("bn.keys row survived a rolled-back tx")
	}
}

func TestFetchOldestSignaturesPerSourceOldestFirst(t *testing.T) {
	resetSigs(t)
	s := newBareStore()
	ctx := context.Background()
	keyID, err := s.GetOrCreateKeyID(ctx, []byte("pubkey-fetch-persrc"), v1.Curve_CURVE_SECP256K1, v1.Algo_ALGO_ECDSA)
	if err != nil {
		t.Fatalf("GetOrCreateKeyID: %v", err)
	}
	eth10, eth20, eth30, gno5 := testsig.ECDSA(t, 1)[0], testsig.ECDSA(t, 1)[0], testsig.ECDSA(t, 1)[0], testsig.ECDSA(t, 1)[0]
	seedSig(t, keyID, eth30.R, eth30.S, eth30.MsgHash, "ethereum", 30)
	seedSig(t, keyID, eth10.R, eth10.S, eth10.MsgHash, "ethereum", 10)
	seedSig(t, keyID, eth20.R, eth20.S, eth20.MsgHash, "ethereum", 20)
	seedSig(t, keyID, gno5.R, gno5.S, gno5.MsgHash, "gnosis", 5)

	got, err := s.FetchOldestSignatures(ctx, keyID, "ethereum", 2)
	if err != nil {
		t.Fatalf("FetchOldestSignatures: %v", err)
	}
	if len(got) != 2 {
		t.Fatalf("got %d rows, want 2", len(got))
	}
	if !bytes.Equal(got[0].R, eth10.R) || !bytes.Equal(got[1].R, eth20.R) {
		t.Fatalf("rows = [%x %x], want [eth10 eth20] (oldest-first, ethereum only)", got[0].R, got[1].R)
	}
	if !bytes.Equal(got[0].S, eth10.S) || !bytes.Equal(got[0].MsgHash, eth10.MsgHash) {
		t.Fatalf("row 0 s/msg_hash = (%x,%x), want eth10's", got[0].S, got[0].MsgHash)
	}
}

func TestFetchOldestSignaturesPooledSpansSources(t *testing.T) {
	resetSigs(t)
	s := newBareStore()
	ctx := context.Background()
	keyID, err := s.GetOrCreateKeyID(ctx, []byte("pubkey-fetch-pooled"), v1.Curve_CURVE_SECP256K1, v1.Algo_ALGO_ECDSA)
	if err != nil {
		t.Fatalf("GetOrCreateKeyID: %v", err)
	}
	eth30, gno10, eth20 := testsig.ECDSA(t, 1)[0], testsig.ECDSA(t, 1)[0], testsig.ECDSA(t, 1)[0]
	seedSig(t, keyID, eth30.R, eth30.S, eth30.MsgHash, "ethereum", 30)
	seedSig(t, keyID, gno10.R, gno10.S, gno10.MsgHash, "gnosis", 10)
	seedSig(t, keyID, eth20.R, eth20.S, eth20.MsgHash, "ethereum", 20)

	got, err := s.FetchOldestSignatures(ctx, keyID, "@pooled", 3)
	if err != nil {
		t.Fatalf("FetchOldestSignatures: %v", err)
	}
	wantR := [][]byte{gno10.R, eth20.R, eth30.R}
	if len(got) != 3 {
		t.Fatalf("got %d rows, want 3 (pooled spans sources)", len(got))
	}
	for i, w := range wantR {
		if !bytes.Equal(got[i].R, w) {
			t.Fatalf("row %d r = %s, want %s (pooled, oldest-first)", i, got[i].R, w)
		}
	}
}

func TestFetchSlideWindowPoolPooledSpansSources(t *testing.T) {
	resetSigs(t)
	s := newBareStore()
	ctx := context.Background()
	keyID, err := s.GetOrCreateKeyID(ctx, []byte("pubkey-slidepool-pooled"), v1.Curve_CURVE_SECP256K1, v1.Algo_ALGO_ECDSA)
	if err != nil {
		t.Fatalf("GetOrCreateKeyID: %v", err)
	}
	a, b, c, d := testsig.ECDSA(t, 1)[0], testsig.ECDSA(t, 1)[0], testsig.ECDSA(t, 1)[0], testsig.ECDSA(t, 1)[0]
	seedSig(t, keyID, a.R, a.S, a.MsgHash, "ethereum", 10)
	seedSig(t, keyID, b.R, b.S, b.MsgHash, "gnosis", 20)
	seedSig(t, keyID, c.R, c.S, c.MsgHash, "ethereum", 30)
	seedSig(t, keyID, d.R, d.S, d.MsgHash, "gnosis", 40)

	pool, err := s.FetchSlideWindowPool(ctx, keyID, "@pooled", []int64{40}, 3)
	if err != nil {
		t.Fatalf("FetchSlideWindowPool: %v", err)
	}
	wantSeqs := []int64{20, 30, 40}
	if len(pool) != len(wantSeqs) {
		t.Fatalf("pool = %d rows, want 3 (merged tail spanning both sources)", len(pool))
	}
	for i, w := range wantSeqs {
		if pool[i].IngestSeq != w {
			t.Fatalf("pool[%d] ingest_seq = %d, want %d (merged oldest-first)", i, pool[i].IngestSeq, w)
		}
	}
}

func TestFetchOldestSignaturesFewerThanN(t *testing.T) {
	resetSigs(t)
	s := newBareStore()
	ctx := context.Background()
	keyID, err := s.GetOrCreateKeyID(ctx, []byte("pubkey-fetch-fewer"), v1.Curve_CURVE_SECP256K1, v1.Algo_ALGO_ECDSA)
	if err != nil {
		t.Fatalf("GetOrCreateKeyID: %v", err)
	}
	one, two := testsig.ECDSA(t, 1)[0], testsig.ECDSA(t, 1)[0]
	seedSig(t, keyID, one.R, one.S, one.MsgHash, "ethereum", 1)
	seedSig(t, keyID, two.R, two.S, two.MsgHash, "ethereum", 2)

	got, err := s.FetchOldestSignatures(ctx, keyID, "ethereum", 10)
	if err != nil {
		t.Fatalf("FetchOldestSignatures: %v", err)
	}
	if len(got) != 2 {
		t.Fatalf("got %d rows, want 2 (all stored, fewer than N)", len(got))
	}
}

func resetSigsAndKeys(t *testing.T) {
	t.Helper()
	reset(t)
	resetSigs(t)
}

func TestApplyIngestPersistsSignatureMetadata(t *testing.T) {
	resetSigsAndKeys(t)
	s := newBareStore()
	ctx := context.Background()
	pubkey := []byte("pubkey-sigmeta")
	seedParam(t, v1.Curve_CURVE_SECP256K1, v1.Algo_ALGO_ECDSA, 1)
	keyID, err := s.GetOrCreateKeyID(ctx, pubkey, v1.Curve_CURVE_SECP256K1, v1.Algo_ALGO_ECDSA)
	if err != nil {
		t.Fatalf("GetOrCreateKeyID: %v", err)
	}
	sig := distinctSig(t, 700)
	sig.Metadata = map[string]string{"blk": "850000", "txid": "deadbeef"}
	if _, _, err := ingestAndDrain(t, s, ctx, pgstore.IngestUpdate{
		Pubkey: pubkey, KeyID: keyID, Source: testSource,
		Curve: v1.Curve_CURVE_SECP256K1, Algo: v1.Algo_ALGO_ECDSA,
		Sigs: []pgstore.SigInsert{sig},
	}); err != nil {
		t.Fatalf("ApplyIngest: %v", err)
	}
	var blk, txid string
	if err := pool.QueryRow(ctx,
		`SELECT metadata->>'blk', metadata->>'txid' FROM bn.signatures WHERE key_id=$1`,
		keyID).Scan(&blk, &txid); err != nil {
		t.Fatalf("read signature metadata: %v", err)
	}
	if blk != "850000" || txid != "deadbeef" {
		t.Fatalf("metadata = blk %q txid %q, want blk 850000 txid deadbeef", blk, txid)
	}
}

func TestApplyIngestStoresAbsentMetadataAsNull(t *testing.T) {
	resetSigsAndKeys(t)
	s := newBareStore()
	ctx := context.Background()
	pubkey := []byte("pubkey-nometa")
	seedParam(t, v1.Curve_CURVE_SECP256K1, v1.Algo_ALGO_ECDSA, 1)
	keyID, err := s.GetOrCreateKeyID(ctx, pubkey, v1.Curve_CURVE_SECP256K1, v1.Algo_ALGO_ECDSA)
	if err != nil {
		t.Fatalf("GetOrCreateKeyID: %v", err)
	}
	sig := distinctSig(t, 710)
	if _, _, err := ingestAndDrain(t, s, ctx, pgstore.IngestUpdate{
		Pubkey: pubkey, KeyID: keyID, Source: testSource,
		Curve: v1.Curve_CURVE_SECP256K1, Algo: v1.Algo_ALGO_ECDSA,
		Sigs: []pgstore.SigInsert{sig},
	}); err != nil {
		t.Fatalf("ApplyIngest: %v", err)
	}
	var isNull bool
	if err := pool.QueryRow(ctx,
		`SELECT metadata IS NULL FROM bn.signatures WHERE key_id=$1`, keyID).Scan(&isNull); err != nil {
		t.Fatalf("read metadata null-ness: %v", err)
	}
	if !isNull {
		t.Fatal("metadata is not NULL, want SQL NULL for a signature with no provenance metadata")
	}
}
