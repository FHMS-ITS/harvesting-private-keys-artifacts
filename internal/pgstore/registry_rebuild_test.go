package pgstore_test

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"io"
	"log/slog"
	"strings"
	"testing"

	v1 "bn/schemas/gen/go/biased_nonces/v1"

	"bn/internal/pgstore"
	"bn/internal/reuse"
	"bn/internal/smallnonce"
	"bn/internal/testsig"
)

func discardLog() *slog.Logger { return slog.New(slog.NewTextHandler(io.Discard, nil)) }

func TestRebuildFromSignaturesRestoresEveryPoint(t *testing.T) {
	resetSigsAndKeys(t)
	s := newBareStore()
	ctx := context.Background()

	type ingested struct {
		keyID int64
		rs    [][]byte
	}
	var all []ingested
	for _, pubkey := range [][]byte{[]byte("rebuild-key-a"), []byte("rebuild-key-b")} {
		keyID, err := s.GetOrCreateKeyID(ctx, pubkey, v1.Curve_CURVE_SECP256K1, v1.Algo_ALGO_ECDSA)
		if err != nil {
			t.Fatalf("GetOrCreateKeyID: %v", err)
		}
		sigs := distinctSigs(t, 4, 0)
		if _, _, err := ingestAndDrain(t, s, ctx, pgstore.IngestUpdate{
			Pubkey: pubkey, KeyID: keyID, Source: testSource,
			Curve: v1.Curve_CURVE_SECP256K1, Algo: v1.Algo_ALGO_ECDSA, Sigs: sigs,
		}); err != nil {
			t.Fatalf("ApplyIngest: %v", err)
		}
		rec := ingested{keyID: keyID}
		for _, sig := range sigs {
			rec.rs = append(rec.rs, sig.R)
		}
		all = append(all, rec)
	}

	if err := testRegistry.DeleteAll(); err != nil {
		t.Fatalf("DeleteAll: %v", err)
	}
	for _, rec := range all {
		for _, r := range rec.rs {
			if _, found, err := testRegistry.Get(int16(v1.Curve_CURVE_SECP256K1), r); err != nil || found {
				t.Fatalf("test premise: r=%x still present after DeleteAll (found=%v err=%v)", r, found, err)
			}
		}
	}

	if err := s.RebuildFromSignatures(ctx, 4, discardLog()); err != nil {
		t.Fatalf("RebuildFromSignatures: %v", err)
	}

	for _, rec := range all {
		for _, r := range rec.rs {
			got, found, err := testRegistry.Get(int16(v1.Curve_CURVE_SECP256K1), r)
			if err != nil {
				t.Fatalf("Get(r=%x): %v", r, err)
			}
			if !found {
				t.Errorf("r=%x absent after the rebuild: its reuse would never be detected again", r)
				continue
			}
			if got.SmallNonce {
				t.Errorf("r=%x came back as a small-nonce entry, want an owner entry", r)
			}
			if got.Owner != rec.keyID {
				t.Errorf("r=%x owner = %d, want %d", r, got.Owner, rec.keyID)
			}
		}
	}
}

func TestRebuildFromSignaturesIsIdempotent(t *testing.T) {
	resetSigsAndKeys(t)
	s := newBareStore()
	ctx := context.Background()
	pubkey := []byte("rebuild-idem")
	keyID, err := s.GetOrCreateKeyID(ctx, pubkey, v1.Curve_CURVE_SECP256K1, v1.Algo_ALGO_ECDSA)
	if err != nil {
		t.Fatalf("GetOrCreateKeyID: %v", err)
	}
	sigs := distinctSigs(t, 3, 0)
	if _, _, err := ingestAndDrain(t, s, ctx, pgstore.IngestUpdate{
		Pubkey: pubkey, KeyID: keyID, Source: testSource,
		Curve: v1.Curve_CURVE_SECP256K1, Algo: v1.Algo_ALGO_ECDSA, Sigs: sigs,
	}); err != nil {
		t.Fatalf("ApplyIngest: %v", err)
	}
	if err := testRegistry.DeleteAll(); err != nil {
		t.Fatalf("DeleteAll: %v", err)
	}
	for i := 0; i < 2; i++ {
		if err := s.RebuildFromSignatures(ctx, 2, discardLog()); err != nil {
			t.Fatalf("RebuildFromSignatures pass %d: %v", i+1, err)
		}
	}
	for _, sig := range sigs {
		got, found, err := testRegistry.Get(int16(v1.Curve_CURVE_SECP256K1), sig.R)
		if err != nil || !found {
			t.Fatalf("r=%x after two passes: found=%v err=%v", sig.R, found, err)
		}
		if got.Owner != keyID {
			t.Errorf("r=%x owner = %d after two passes, want %d", sig.R, got.Owner, keyID)
		}
	}
}

func TestRebuildFromSignaturesFailsOnUnresolvableKeyID(t *testing.T) {
	resetSigsAndKeys(t)
	s := newBareStore()
	ctx := context.Background()
	pubkey := []byte("rebuild-orphan")
	keyID, err := s.GetOrCreateKeyID(ctx, pubkey, v1.Curve_CURVE_SECP256K1, v1.Algo_ALGO_ECDSA)
	if err != nil {
		t.Fatalf("GetOrCreateKeyID: %v", err)
	}
	if _, _, err := ingestAndDrain(t, s, ctx, pgstore.IngestUpdate{
		Pubkey: pubkey, KeyID: keyID, Source: testSource,
		Curve: v1.Curve_CURVE_SECP256K1, Algo: v1.Algo_ALGO_ECDSA, Sigs: distinctSigs(t, 2, 0),
	}); err != nil {
		t.Fatalf("ApplyIngest: %v", err)
	}
	if _, err := pool.Exec(ctx, `DELETE FROM bn.pubkeys WHERE key_id = $1`, keyID); err != nil {
		t.Fatalf("delete pubkey: %v", err)
	}
	if err := s.RebuildFromSignatures(ctx, 1, discardLog()); err == nil {
		t.Fatal("RebuildFromSignatures succeeded over a signature with no bn.pubkeys row; " +
			"want a loud failure rather than a silently-skipped row")
	}
}

func TestRebuildFromSignaturesFailsOnUnresolvableSource(t *testing.T) {
	resetSigsAndKeys(t)
	s := newBareStore()
	ctx := context.Background()
	const d = 0x62
	const k = 0x9999
	first := testsig.ECDSANonceKey(t, d, k, 901)
	second := testsig.ECDSANonceKey(t, d, k, 902)
	keyID, err := s.GetOrCreateKeyID(ctx, first.Pubkey, secp, v1.Algo_ALGO_ECDSA)
	if err != nil {
		t.Fatalf("GetOrCreateKeyID: %v", err)
	}
	ingestECDSA(t, s, first.Pubkey, keyID, first.Sig, 1)
	if err := testRegistry.DeleteAll(); err != nil {
		t.Fatalf("DeleteAll: %v", err)
	}
	ingestECDSA(t, s, first.Pubkey, keyID, second.Sig, 2)

	if _, err := pool.Exec(ctx, `DELETE FROM bn.sources WHERE source = $1`, testSource); err != nil {
		t.Fatalf("delete source: %v", err)
	}
	if err := s.RebuildFromSignatures(ctx, 1, discardLog()); err == nil {
		t.Fatal("RebuildFromSignatures succeeded over a FINDING whose source is unknown; " +
			"its ±k convention is unknown, so any recovery would be computed under a guess")
	}
}

func TestRebuildFromSignaturesFailsOnWrongWidthR(t *testing.T) {
	resetSigsAndKeys(t)
	s := newBareStore()
	ctx := context.Background()
	pubkey := []byte("rebuild-badwidth")
	keyID, err := s.GetOrCreateKeyID(ctx, pubkey, v1.Curve_CURVE_SECP256K1, v1.Algo_ALGO_ECDSA)
	if err != nil {
		t.Fatalf("GetOrCreateKeyID: %v", err)
	}
	if _, err := pool.Exec(ctx, `
		INSERT INTO bn.signatures (key_id, r, s, msg_hash, source, ingest_seq)
		VALUES ($1, $2, $3, $4, $5, 1)`,
		keyID, make([]byte, 16), make([]byte, 32), make([]byte, 32), testSource); err != nil {
		t.Fatalf("insert short-r signature: %v", err)
	}
	if err := s.RebuildFromSignatures(ctx, 1, discardLog()); err == nil {
		t.Fatal("RebuildFromSignatures accepted a 16-byte r on secp256k1; it would have keyed " +
			"a different point than the one the signature is on")
	}
}

func TestRebuildFromSignaturesSplitsALargeKeyAcrossCalls(t *testing.T) {
	resetSigsAndKeys(t)
	s := newBareStore()
	ctx := context.Background()
	pubkey := []byte("rebuild-bigkey")
	keyID, err := s.GetOrCreateKeyID(ctx, pubkey, v1.Curve_CURVE_SECP256K1, v1.Algo_ALGO_ECDSA)
	if err != nil {
		t.Fatalf("GetOrCreateKeyID: %v", err)
	}
	const points = 2_500
	sigs := distinctSigs(t, points, 0)
	if _, _, err := ingestAndDrain(t, s, ctx, pgstore.IngestUpdate{
		Pubkey: pubkey, KeyID: keyID, Source: testSource,
		Curve: v1.Curve_CURVE_SECP256K1, Algo: v1.Algo_ALGO_ECDSA, Sigs: sigs,
	}); err != nil {
		t.Fatalf("ApplyIngest: %v", err)
	}
	if err := testRegistry.DeleteAll(); err != nil {
		t.Fatalf("DeleteAll: %v", err)
	}
	if err := s.RebuildFromSignatures(ctx, 2, discardLog()); err != nil {
		t.Fatalf("RebuildFromSignatures: %v", err)
	}
	missing := 0
	for _, sig := range sigs {
		if _, found, err := testRegistry.Get(int16(v1.Curve_CURVE_SECP256K1), sig.R); err != nil || !found {
			missing++
		}
	}
	if missing != 0 {
		t.Errorf("%d of %d points missing after rebuilding a key larger than one call", missing, points)
	}
}

func TestRebuildFromSignaturesOnEmptyCorpus(t *testing.T) {
	resetSigsAndKeys(t)
	if err := newBareStore().RebuildFromSignatures(context.Background(), 4, discardLog()); err != nil {
		t.Fatalf("RebuildFromSignatures over an empty corpus: %v", err)
	}
}

func TestRebuildFromSignaturesRejectsBadArguments(t *testing.T) {
	resetSigsAndKeys(t)
	s := newBareStore()
	ctx := context.Background()
	if err := s.RebuildFromSignatures(ctx, 0, discardLog()); err == nil {
		t.Error("RebuildFromSignatures accepted workers=0")
	}
	if err := s.RebuildFromSignatures(ctx, 4, nil); err == nil {
		t.Error("RebuildFromSignatures accepted a nil logger")
	}
}

func TestRebuildRecoversCrossKeyReuseLostToACrash(t *testing.T) {
	resetSigsAndKeys(t)
	s := newBareStore()
	ctx := context.Background()

	const dA, dB = 0x51, 0x52
	const sharedK = 0x7777
	a := testsig.ECDSANonceKey(t, dA, sharedK, 901)
	b := testsig.ECDSANonceKey(t, dB, sharedK, 902)
	if !bytes.Equal(a.Sig.R, b.Sig.R) {
		t.Fatal("test setup: both signatures must share one nonce, so one r")
	}
	keyA, err := s.GetOrCreateKeyID(ctx, a.Pubkey, secp, v1.Algo_ALGO_ECDSA)
	if err != nil {
		t.Fatalf("GetOrCreateKeyID A: %v", err)
	}
	ingestECDSA(t, s, a.Pubkey, keyA, a.Sig, 1)

	if err := testRegistry.DeleteAll(); err != nil {
		t.Fatalf("DeleteAll: %v", err)
	}

	keyB, err := s.GetOrCreateKeyID(ctx, b.Pubkey, secp, v1.Algo_ALGO_ECDSA)
	if err != nil {
		t.Fatalf("GetOrCreateKeyID B: %v", err)
	}
	ingestECDSA(t, s, b.Pubkey, keyB, b.Sig, 2)

	if rows := pendingReuseRows(t); len(rows) != 0 {
		t.Fatalf("test premise: %d pending_reuse rows, want 0 — the reuse must be MISSED "+
			"before the rebuild, or this test proves nothing", len(rows))
	}

	if err := s.RebuildFromSignatures(ctx, 2, discardLog()); err != nil {
		t.Fatalf("RebuildFromSignatures: %v", err)
	}

	if rows := pendingReuseRows(t); len(rows) != 1 {
		t.Fatalf("pending_reuse has %d rows after the rebuild, want 1: the recovered shared "+
			"nonce was never queued", len(rows))
	}
	if _, _, err := reuse.DrainPending(ctx, s, testSolver(), pgstore.NewReuseSolveMemo()); err != nil {
		t.Fatalf("DrainPending: %v", err)
	}
	var participants int
	if err := pool.QueryRow(ctx,
		`SELECT count(DISTINCT pubkey) FROM bn.nonce_reuse_members WHERE curve = $1 AND r = $2`,
		int16(secp), a.Sig.R).Scan(&participants); err != nil {
		t.Fatalf("count participants: %v", err)
	}
	if participants != 2 {
		t.Errorf("the reuse component holds %d distinct keys after the rebuild, want 2 (A and B): "+
			"the shared nonce is not recoverable by any later lever or cycle", participants)
	}
}

func TestRebuildRecoversIntraKeyDupNonceLostToACrash(t *testing.T) {
	resetSigsAndKeys(t)
	s := newBareStore()
	ctx := context.Background()

	const d = 0x61
	const k = 0x8888
	first := testsig.ECDSANonceKey(t, d, k, 801)
	second := testsig.ECDSANonceKey(t, d, k, 802)
	if !bytes.Equal(first.Sig.R, second.Sig.R) {
		t.Fatal("test setup: one key reusing one nonce must give one r")
	}
	if bytes.Equal(first.Sig.MsgHash, second.Sig.MsgHash) {
		t.Fatal("test setup: the two signatures must be over different messages")
	}
	keyID, err := s.GetOrCreateKeyID(ctx, first.Pubkey, secp, v1.Algo_ALGO_ECDSA)
	if err != nil {
		t.Fatalf("GetOrCreateKeyID: %v", err)
	}
	ingestECDSA(t, s, first.Pubkey, keyID, first.Sig, 1)

	if err := testRegistry.DeleteAll(); err != nil {
		t.Fatalf("DeleteAll: %v", err)
	}
	ingestECDSA(t, s, first.Pubkey, keyID, second.Sig, 2)

	if rows := pendingReuseRows(t); len(rows) != 0 {
		t.Fatalf("test premise: %d pending_reuse rows, want 0 — the duplicate nonce must be "+
			"MISSED before the rebuild", len(rows))
	}

	if err := s.RebuildFromSignatures(ctx, 2, discardLog()); err != nil {
		t.Fatalf("RebuildFromSignatures: %v", err)
	}

	if rows := pendingReuseRows(t); len(rows) != 1 {
		t.Fatalf("pending_reuse has %d rows after the rebuild, want 1: the intra-key duplicate "+
			"nonce was dropped by the Owner == key_id filter with no adjacency to catch it", len(rows))
	}
	if _, _, err := reuse.DrainPending(ctx, s, testSolver(), pgstore.NewReuseSolveMemo()); err != nil {
		t.Fatalf("DrainPending: %v", err)
	}
	if status, priv := keyStatusPriv(t, first.Pubkey); status == 1 || len(priv) == 0 {
		t.Errorf("the key is still ACTIVE after the rebuild (status=%d, priv=%d bytes): its "+
			"duplicate nonce was never recovered", status, len(priv))
	}
}

func TestRebuildDetectsIntraKeyDupStraddlingAPageBoundary(t *testing.T) {
	resetSigsAndKeys(t)
	s := newBareStore()
	ctx := context.Background()
	pubkey := []byte("rebuild-page-straddle")
	keyID, err := s.GetOrCreateKeyID(ctx, pubkey, secp, v1.Algo_ALGO_ECDSA)
	if err != nil {
		t.Fatalf("GetOrCreateKeyID: %v", err)
	}
	if _, err := pool.Exec(ctx, `
		INSERT INTO bn.keys (pubkey, source, curve, algo, status)
		VALUES ($1, $2, $3, $4, 1)`, pubkey, testSource, int16(secp), int16(v1.Algo_ALGO_ECDSA)); err != nil {
		t.Fatalf("insert bn.keys row: %v", err)
	}

	const dupR = pgstore.RebuildPageRowsForTest
	if _, err := pool.Exec(ctx, `
		INSERT INTO bn.signatures (key_id, r, s, msg_hash, source, ingest_seq)
		SELECT $1,
		       decode(lpad(to_hex(g), 64, '0'), 'hex'),
		       decode(lpad(to_hex(g), 64, '0'), 'hex'),
		       decode(lpad(to_hex(1), 64, '0'), 'hex'),
		       $2, g
		FROM generate_series(1, $3) AS g`, keyID, testSource, dupR-1); err != nil {
		t.Fatalf("insert leading rows: %v", err)
	}
	for i, msg := range []int{1, 2} {
		if _, err := pool.Exec(ctx, `
			INSERT INTO bn.signatures (key_id, r, s, msg_hash, source, ingest_seq)
			VALUES ($1, decode(lpad(to_hex($2::int), 64, '0'), 'hex'),
			            decode(lpad(to_hex($2::int), 64, '0'), 'hex'),
			            decode(lpad(to_hex($3::int), 64, '0'), 'hex'), $4, $5)`,
			keyID, dupR, msg, testSource, 100000+i); err != nil {
			t.Fatalf("insert duplicate-nonce row %d: %v", msg, err)
		}
	}
	if _, err := pool.Exec(ctx, `
		INSERT INTO bn.signatures (key_id, r, s, msg_hash, source, ingest_seq)
		SELECT $1,
		       decode(lpad(to_hex(g), 64, '0'), 'hex'),
		       decode(lpad(to_hex(g), 64, '0'), 'hex'),
		       decode(lpad(to_hex(1), 64, '0'), 'hex'),
		       $2, g
		FROM generate_series(20001, 20010) AS g`, keyID, testSource); err != nil {
		t.Fatalf("insert trailing rows: %v", err)
	}

	if err := s.RebuildFromSignatures(ctx, 1, discardLog()); err != nil {
		t.Fatalf("RebuildFromSignatures: %v", err)
	}

	var dupBytes []byte
	if err := pool.QueryRow(ctx,
		`SELECT decode(lpad(to_hex($1::int), 64, '0'), 'hex')`, dupR).Scan(&dupBytes); err != nil {
		t.Fatalf("encode dup r: %v", err)
	}
	rows := pendingReuseRows(t)
	if len(rows) != 1 || !bytes.Equal(rows[0], dupBytes) {
		t.Fatalf("pending_reuse = %x, want exactly [%x]: the duplicate nonce straddles the "+
			"page boundary, so a cursor that is not the full primary key never scans its "+
			"second row and the finding is lost", rows, dupBytes)
	}
}

func TestRebuildOverACleanCorpusEnqueuesNothing(t *testing.T) {
	resetSigsAndKeys(t)
	s := newBareStore()
	ctx := context.Background()
	pubkey := []byte("rebuild-clean")
	keyID, err := s.GetOrCreateKeyID(ctx, pubkey, secp, v1.Algo_ALGO_ECDSA)
	if err != nil {
		t.Fatalf("GetOrCreateKeyID: %v", err)
	}
	if _, _, err := ingestAndDrain(t, s, ctx, pgstore.IngestUpdate{
		Pubkey: pubkey, KeyID: keyID, Source: testSource,
		Curve: secp, Algo: v1.Algo_ALGO_ECDSA, Sigs: distinctSigs(t, 5, 0),
	}); err != nil {
		t.Fatalf("ApplyIngest: %v", err)
	}
	if err := s.RebuildFromSignatures(ctx, 2, discardLog()); err != nil {
		t.Fatalf("RebuildFromSignatures: %v", err)
	}
	if rows := pendingReuseRows(t); len(rows) != 0 {
		t.Errorf("pending_reuse has %d rows after rebuilding a corpus with no reuse, want 0: "+
			"a collision naming the scanning key itself is not a finding, and enqueuing those "+
			"would queue essentially the whole corpus", len(rows))
	}
}

func TestRebuildDoesNotEnqueueASeededSmallNoncePointSignedTwice(t *testing.T) {
	resetSigsAndKeys(t)
	s := newBareStore()
	s.UseSmallNonceRecovery(smallnonce.RecoverFunc())
	ctx := context.Background()

	const k = 5
	first := testsig.ECDSANonceKey(t, 0x5A11, k, 901)
	second := testsig.ECDSANonceKey(t, 0x5A11, k, 902)
	if !bytes.Equal(first.Sig.R, second.Sig.R) {
		t.Fatal("test setup: one key reusing one nonce must give one r")
	}
	if bytes.Equal(first.Sig.MsgHash, second.Sig.MsgHash) {
		t.Fatal("test setup: the two signatures must be over different messages")
	}
	keyID, err := s.GetOrCreateKeyID(ctx, first.Pubkey, secp, v1.Algo_ALGO_ECDSA)
	if err != nil {
		t.Fatalf("GetOrCreateKeyID: %v", err)
	}
	if _, err := pool.Exec(ctx, `
		INSERT INTO bn.keys (pubkey, source, curve, algo, status)
		VALUES ($1, $2, $3, $4, 1)`,
		first.Pubkey, testSource, int16(secp), int16(v1.Algo_ALGO_ECDSA)); err != nil {
		t.Fatalf("insert bn.keys row: %v", err)
	}
	for i, sig := range []testsig.Sig{first.Sig, second.Sig} {
		if _, err := pool.Exec(ctx, `
			INSERT INTO bn.signatures (key_id, r, s, msg_hash, source, ingest_seq)
			VALUES ($1, $2, $3, $4, $5, $6)`,
			keyID, sig.R, sig.S, sig.MsgHash, testSource, int64(910+i)); err != nil {
			t.Fatalf("insert signature %d: %v", i, err)
		}
	}
	seedSmallNonce(t, int16(secp), first.Sig.R, k)

	if err := s.RebuildFromSignatures(ctx, 2, discardLog()); err != nil {
		t.Fatalf("RebuildFromSignatures: %v", err)
	}

	if rows := pendingReuseRows(t); len(rows) != 0 {
		t.Errorf("pending_reuse has %d rows, want 0: the rebuild queued a SEEDED small-nonce "+
			"point, which the reuse drain fails loud on — that row head-of-line blocks the "+
			"whole queue forever", len(rows))
	}
	status, priv := keyStatusPriv(t, first.Pubkey)
	if status == 1 {
		t.Errorf("key is still ACTIVE (status=%d): the seeded small-nonce point must be "+
			"broken inline by the rebuild, not merely skipped", status)
	}
	if !bytes.Equal(priv, first.Priv) {
		t.Errorf("recovered key = %x, want %x", priv, first.Priv)
	}

	var replay []byte
	if err := pool.QueryRow(ctx, `
		SELECT replay FROM bn.key_break_class
		 WHERE pubkey = $1 AND source = $2 AND class = $3`,
		first.Pubkey, testSource, int16(pgstore.ClassSmallNonce)).Scan(&replay); err != nil {
		t.Fatalf("read the small-nonce class row: %v", err)
	}
	if replay == nil {
		t.Fatal("bn.key_break_class.replay is NULL for a rebuild-discovered small-nonce break: " +
			"nothing else records which signature reproduced it, so the break is unreproducible")
	}
	var blob struct {
		Class      int `json:"class"`
		Signatures []struct {
			R       string `json:"r"`
			MsgHash string `json:"msg_hash"`
		} `json:"signatures"`
	}
	if err := json.Unmarshal(replay, &blob); err != nil {
		t.Fatalf("unmarshal replay blob %s: %v", replay, err)
	}
	if blob.Class != int(pgstore.ClassSmallNonce) {
		t.Errorf("replay class = %d, want %d", blob.Class, pgstore.ClassSmallNonce)
	}
	if len(blob.Signatures) != 1 {
		t.Fatalf("replay carries %d signatures, want exactly the one that reproduces the break",
			len(blob.Signatures))
	}
	if got := blob.Signatures[0].R; got != hex.EncodeToString(first.Sig.R) {
		t.Errorf("replay r = %s, want %s", got, hex.EncodeToString(first.Sig.R))
	}
	if got := blob.Signatures[0].MsgHash; got != hex.EncodeToString(first.Sig.MsgHash) {
		t.Errorf("replay msg_hash = %s, want %s (the blob must name the signature that "+
			"reproduces the break, not merely the nonce point)", got, hex.EncodeToString(first.Sig.MsgHash))
	}
}

func TestRebuildFailsLoudOnASeededSmallNoncePointWithNoRecoveryFunc(t *testing.T) {
	resetSigsAndKeys(t)
	s := newBareStore()
	ctx := context.Background()

	const k = 5
	small := testsig.ECDSANonceKey(t, 0x5A12, k, 903)
	keyID, err := s.GetOrCreateKeyID(ctx, small.Pubkey, secp, v1.Algo_ALGO_ECDSA)
	if err != nil {
		t.Fatalf("GetOrCreateKeyID: %v", err)
	}
	if _, err := pool.Exec(ctx, `
		INSERT INTO bn.signatures (key_id, r, s, msg_hash, source, ingest_seq)
		VALUES ($1, $2, $3, $4, $5, $6)`,
		keyID, small.Sig.R, small.Sig.S, small.Sig.MsgHash, testSource, int64(920)); err != nil {
		t.Fatalf("insert signature: %v", err)
	}
	seedSmallNonce(t, int16(secp), small.Sig.R, k)

	if err := s.RebuildFromSignatures(ctx, 2, discardLog()); err == nil {
		t.Fatal("RebuildFromSignatures = nil error on a seeded small-nonce point with no " +
			"recovery function, want fail-loud: the break would be silently skipped")
	}
}

func TestRebuildShardsAreOnePerPartitionOfSignatures(t *testing.T) {
	ctx := context.Background()
	s := newBareStore()

	rows, err := pool.Query(ctx, `
		SELECT quote_ident(n.nspname) || '.' || quote_ident(c.relname)
		  FROM pg_inherits i
		  JOIN pg_class c ON c.oid = i.inhrelid
		  JOIN pg_namespace n ON n.oid = c.relnamespace
		 WHERE i.inhparent = 'bn.signatures'::regclass
		 ORDER BY 1`)
	if err != nil {
		t.Fatalf("enumerate partitions: %v", err)
	}
	defer rows.Close()
	want := map[string]bool{}
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			t.Fatalf("scan partition: %v", err)
		}
		want[name] = true
	}
	if err := rows.Err(); err != nil {
		t.Fatalf("iterate partitions: %v", err)
	}
	if len(want) == 0 {
		t.Fatal("test premise: bn.signatures has no partitions")
	}

	got := pgstore.RebuildShardTablesForTest(t, ctx, s)
	if len(got) != len(want) {
		t.Fatalf("rebuild produced %d shards for %d partitions — a shard count that is not the "+
			"partition count means the scan is not partition-aligned and every page will "+
			"merge-append the whole table:\ngot:  %v\nwant: %d partitions", len(got), len(want), got, len(want))
	}
	seen := map[string]bool{}
	for _, table := range got {
		if !want[table] {
			t.Errorf("shard names %q, which is not a partition of bn.signatures", table)
		}
		if seen[table] {
			t.Errorf("partition %q is covered by two shards — its rows would be scanned twice", table)
		}
		seen[table] = true
	}
	for table := range want {
		if !seen[table] {
			t.Errorf("partition %q is covered by NO shard: every row in it would be silently "+
				"missing from the rebuilt registry", table)
		}
	}
}

func TestRebuildPagePlanIsOneIndexScanNotAMergeAppend(t *testing.T) {
	ctx := context.Background()
	s := newBareStore()

	keyID, err := s.GetOrCreateKeyID(ctx, []byte("rebuild-plan-key"),
		v1.Curve_CURVE_SECP256K1, v1.Algo_ALGO_ECDSA)
	if err != nil {
		t.Fatalf("GetOrCreateKeyID: %v", err)
	}
	for i := 0; i < 8; i++ {
		b := []byte{byte(i)}
		seedSig(t, keyID, b, b, b, testSource, int64((i+1)*10))
	}
	if _, err := pool.Exec(ctx, "ANALYZE bn.signatures"); err != nil {
		t.Fatalf("analyze: %v", err)
	}

	shards := pgstore.RebuildShardTablesForTest(t, ctx, s)
	if len(shards) == 0 {
		t.Fatal("no shards to plan")
	}

	tx, err := pool.Begin(ctx)
	if err != nil {
		t.Fatalf("begin: %v", err)
	}
	defer tx.Rollback(ctx)
	if _, err := tx.Exec(ctx, "SET LOCAL enable_seqscan = off"); err != nil {
		t.Fatalf("disable seqscan: %v", err)
	}

	plan := explain(t, ctx, tx, "EXPLAIN "+pgstore.RebuildPageSQLForTest(shards[0]),
		int64(0), []byte{}, []byte{}, 20)
	if strings.Contains(plan, "Append") {
		t.Fatalf("the rebuild page plan contains Append — it is reading more than the one "+
			"partition the shard names, which is the 64-way fan-out this sharding exists to "+
			"remove:\n%s", plan)
	}
	if !strings.Contains(plan, "Index Only Scan") {
		t.Fatalf("the rebuild page plan is not an INDEX ONLY scan over the partition PK — a heap "+
			"column in the select list makes every row inside a large key a random heap "+
			"fetch:\n%s", plan)
	}
}
