package pgstore_test

import (
	"bytes"
	"context"
	"testing"

	"bn/internal/pgstore"
	"bn/internal/testsig"
	v1 "bn/schemas/gen/go/biased_nonces/v1"
)

func pendingReuseRows(t *testing.T) [][]byte {
	t.Helper()
	rows, err := pool.Query(context.Background(), "SELECT r FROM bn.pending_reuse ORDER BY r")
	if err != nil {
		t.Fatalf("query pending_reuse: %v", err)
	}
	defer rows.Close()
	var out [][]byte
	for rows.Next() {
		var r []byte
		if err := rows.Scan(&r); err != nil {
			t.Fatalf("scan pending_reuse: %v", err)
		}
		out = append(out, r)
	}
	if err := rows.Err(); err != nil {
		t.Fatalf("iterate pending_reuse: %v", err)
	}
	return out
}

func nonceSeenOwner(t *testing.T, curve int16, r []byte) int64 {
	t.Helper()
	entry, found, err := testRegistry.Get(curve, r)
	if err != nil {
		t.Fatalf("read registry owner: %v", err)
	}
	if !found {
		return -1
	}
	if entry.SmallNonce {
		return 0
	}
	return entry.Owner
}

func TestApplyIngestRecordsFirstSightingNoEnqueue(t *testing.T) {
	resetSigsAndKeys(t)
	s := newBareStore()
	ctx := context.Background()
	pubkey := []byte("pubkey-firstseen")
	keyID, err := s.GetOrCreateKeyID(ctx, pubkey, v1.Curve_CURVE_SECP256K1, v1.Algo_ALGO_ECDSA)
	if err != nil {
		t.Fatalf("GetOrCreateKeyID: %v", err)
	}
	sigs := distinctSigs(t, 3, 100)
	if _, _, err := ingestAndDrain(t, s, ctx, pgstore.IngestUpdate{
		Pubkey: pubkey, KeyID: keyID, Source: testSource,
		Curve: v1.Curve_CURVE_SECP256K1, Algo: v1.Algo_ALGO_ECDSA, Sigs: sigs,
	}); err != nil {
		t.Fatalf("ApplyIngest: %v", err)
	}
	for _, sig := range sigs {
		if owner := nonceSeenOwner(t, int16(v1.Curve_CURVE_SECP256K1), sig.R); owner != keyID {
			t.Fatalf("nonce_seen owner for r=%x = %d, want ingesting key %d", sig.R, owner, keyID)
		}
	}
	if rows := pendingReuseRows(t); len(rows) != 0 {
		t.Fatalf("pending_reuse has %d rows after distinct first sightings, want 0", len(rows))
	}
}

func TestApplyIngestEnqueuesCrossKeyReuse(t *testing.T) {
	resetSigsAndKeys(t)
	s := newBareStore()
	ctx := context.Background()
	const bigNonce = int64(1)<<50 + 7
	sigA := testsig.ECDSANonce(t, bigNonce, 11)
	sigB := testsig.ECDSANonce(t, bigNonce, 13)
	if !bytes.Equal(sigA.R, sigB.R) {
		t.Fatalf("test setup: same nonce must give same r (got %x vs %x)", sigA.R, sigB.R)
	}
	pubA, pubB := []byte("pubkey-xkey-A"), []byte("pubkey-xkey-B")
	keyA, err := s.GetOrCreateKeyID(ctx, pubA, v1.Curve_CURVE_SECP256K1, v1.Algo_ALGO_ECDSA)
	if err != nil {
		t.Fatalf("GetOrCreateKeyID A: %v", err)
	}
	keyB, err := s.GetOrCreateKeyID(ctx, pubB, v1.Curve_CURVE_SECP256K1, v1.Algo_ALGO_ECDSA)
	if err != nil {
		t.Fatalf("GetOrCreateKeyID B: %v", err)
	}
	ingest := func(pub []byte, keyID int64, sig testsig.Sig, seq int64) {
		t.Helper()
		if _, _, err := ingestAndDrain(t, s, ctx, pgstore.IngestUpdate{
			Pubkey: pub, KeyID: keyID, Source: testSource,
			Curve: v1.Curve_CURVE_SECP256K1, Algo: v1.Algo_ALGO_ECDSA,
			Sigs: []pgstore.SigInsert{{R: sig.R, S: sig.S, MsgHash: sig.MsgHash, IngestSeq: seq}},
		}); err != nil {
			t.Fatalf("ApplyIngest: %v", err)
		}
	}
	ingest(pubA, keyA, sigA, 1)
	ingest(pubB, keyB, sigB, 2)

	rows := pendingReuseRows(t)
	if len(rows) != 1 || !bytes.Equal(rows[0], sigA.R) {
		t.Fatalf("pending_reuse = %x, want exactly [%x]", rows, sigA.R)
	}
	if owner := nonceSeenOwner(t, int16(v1.Curve_CURVE_SECP256K1), sigA.R); owner != keyA {
		t.Fatalf("nonce_seen owner = %d, want first-seen key A %d", owner, keyA)
	}
	if got := countRows(t,
		`SELECT count(*) FROM bn.nonce_reuse_members WHERE curve=$1 AND r=$2 AND pubkey=$3 AND msg_hash=$4`,
		int16(v1.Curve_CURVE_SECP256K1), sigB.R, pubB, sigB.MsgHash); got != 1 {
		t.Fatalf("cross-key newcomer edge rows = %d, want 1 (key B's colliding sig recorded)", got)
	}
}

func TestApplyIngestIntraKeyReuseEnqueued(t *testing.T) {
	resetSigsAndKeys(t)
	s := newBareStore()
	ctx := context.Background()
	const bigNonce = int64(1)<<50 + 19
	sigA := testsig.ECDSANonce(t, bigNonce, 11)
	sigB := testsig.ECDSANonce(t, bigNonce, 13)
	if !bytes.Equal(sigA.R, sigB.R) {
		t.Fatalf("test setup: same nonce must give same r")
	}
	pubkey := []byte("pubkey-intrakey")
	keyID, err := s.GetOrCreateKeyID(ctx, pubkey, v1.Curve_CURVE_SECP256K1, v1.Algo_ALGO_ECDSA)
	if err != nil {
		t.Fatalf("GetOrCreateKeyID: %v", err)
	}
	ingest := func(sig testsig.Sig, seq int64) {
		t.Helper()
		if _, _, err := ingestAndDrain(t, s, ctx, pgstore.IngestUpdate{
			Pubkey: pubkey, KeyID: keyID, Source: testSource,
			Curve: v1.Curve_CURVE_SECP256K1, Algo: v1.Algo_ALGO_ECDSA,
			Sigs: []pgstore.SigInsert{{R: sig.R, S: sig.S, MsgHash: sig.MsgHash, IngestSeq: seq}},
		}); err != nil {
			t.Fatalf("ApplyIngest: %v", err)
		}
	}
	ingest(sigA, 1)
	ingest(sigB, 2)

	if rows := sigKeyState(t, keyID); rows != 2 {
		t.Fatalf("bn.signatures rows = %d, want 2 (both distinct-message sigs)", rows)
	}
	if owner := nonceSeenOwner(t, int16(v1.Curve_CURVE_SECP256K1), sigA.R); owner != keyID {
		t.Fatalf("nonce_seen owner = %d, want the single key %d", owner, keyID)
	}
	if rows := pendingReuseRows(t); len(rows) != 1 || !bytes.Equal(rows[0], sigA.R) {
		t.Fatalf("pending_reuse = %x, want exactly [%x] (intra-key now goes to the worker)", rows, sigA.R)
	}
	if got := countRows(t,
		`SELECT count(*) FROM bn.nonce_reuse_members WHERE curve=$1 AND r=$2 AND pubkey=$3 AND msg_hash=$4`,
		int16(v1.Curve_CURVE_SECP256K1), sigB.R, pubkey, sigB.MsgHash); got != 1 {
		t.Fatalf("newcomer edge rows = %d, want 1 (bundle 2's colliding sig recorded)", got)
	}
}

func TestApplyIngestBrokenKeyIntraKeyReuseNotEnqueued(t *testing.T) {
	resetSigsAndKeys(t)
	s := newBareStore()
	ctx := context.Background()
	const bigNonce = int64(1)<<50 + 53
	sigA := testsig.ECDSANonce(t, bigNonce, 11)
	sigB := testsig.ECDSANonce(t, bigNonce, 13)
	if !bytes.Equal(sigA.R, sigB.R) {
		t.Fatalf("test setup: same nonce must give same r")
	}
	pubkey := []byte("pubkey-broken-intrakey")
	keyID, err := s.GetOrCreateKeyID(ctx, pubkey, v1.Curve_CURVE_SECP256K1, v1.Algo_ALGO_ECDSA)
	if err != nil {
		t.Fatalf("GetOrCreateKeyID: %v", err)
	}
	ingest := func(sig testsig.Sig, seq int64) {
		t.Helper()
		if _, _, err := ingestAndDrain(t, s, ctx, pgstore.IngestUpdate{
			Pubkey: pubkey, KeyID: keyID, Source: testSource,
			Curve: v1.Curve_CURVE_SECP256K1, Algo: v1.Algo_ALGO_ECDSA,
			Sigs: []pgstore.SigInsert{{R: sig.R, S: sig.S, MsgHash: sig.MsgHash, IngestSeq: seq}},
		}); err != nil {
			t.Fatalf("ApplyIngest: %v", err)
		}
	}
	ingest(sigA, 1)
	markRecovered(t, pubkey, []byte("priv-A"))
	ingest(sigB, 2)

	if rows := sigKeyState(t, keyID); rows != 2 {
		t.Fatalf("bn.signatures rows = %d, want 2 (both distinct-message sigs stored)", rows)
	}
	if rows := pendingReuseRows(t); len(rows) != 0 {
		t.Fatalf("pending_reuse = %x, want empty: a broken key's intra-key reuse has no recovery value", rows)
	}
	if got := countRows(t,
		`SELECT count(*) FROM bn.nonce_reuse_members WHERE curve=$1 AND r=$2`,
		int16(v1.Curve_CURVE_SECP256K1), sigA.R); got != 0 {
		t.Fatalf("nonce_reuse_members = %d, want 0 (broken key's intra-key edge skipped)", got)
	}
}

func TestApplyIngestCrossKeyReuseBrokenOwnerStillEnqueued(t *testing.T) {
	resetSigsAndKeys(t)
	s := newBareStore()
	ctx := context.Background()
	const bigNonce = int64(1)<<50 + 61
	sigA := testsig.ECDSANonce(t, bigNonce, 11)
	sigB := testsig.ECDSANonce(t, bigNonce, 13)
	if !bytes.Equal(sigA.R, sigB.R) {
		t.Fatalf("test setup: shared nonce must give same r")
	}
	pubA, pubB := []byte("pubkey-xkey-brokenowner-A"), []byte("pubkey-xkey-brokenowner-B")
	keyA, err := s.GetOrCreateKeyID(ctx, pubA, v1.Curve_CURVE_SECP256K1, v1.Algo_ALGO_ECDSA)
	if err != nil {
		t.Fatalf("GetOrCreateKeyID A: %v", err)
	}
	keyB, err := s.GetOrCreateKeyID(ctx, pubB, v1.Curve_CURVE_SECP256K1, v1.Algo_ALGO_ECDSA)
	if err != nil {
		t.Fatalf("GetOrCreateKeyID B: %v", err)
	}
	ingest := func(pub []byte, keyID int64, sig testsig.Sig, seq int64) {
		t.Helper()
		if _, _, err := ingestAndDrain(t, s, ctx, pgstore.IngestUpdate{
			Pubkey: pub, KeyID: keyID, Source: testSource,
			Curve: v1.Curve_CURVE_SECP256K1, Algo: v1.Algo_ALGO_ECDSA,
			Sigs: []pgstore.SigInsert{{R: sig.R, S: sig.S, MsgHash: sig.MsgHash, IngestSeq: seq}},
		}); err != nil {
			t.Fatalf("ApplyIngest: %v", err)
		}
	}
	ingest(pubA, keyA, sigA, 1)
	markRecovered(t, pubA, []byte("dA"))
	ingest(pubB, keyB, sigB, 2)

	rows := pendingReuseRows(t)
	if len(rows) != 1 || !bytes.Equal(rows[0], sigA.R) {
		t.Fatalf("pending_reuse = %x, want exactly [%x] (cross-key lever must enqueue despite a broken owner)", rows, sigA.R)
	}
	if got := countRows(t,
		`SELECT count(*) FROM bn.nonce_reuse_members WHERE curve=$1 AND r=$2 AND pubkey=$3 AND msg_hash=$4`,
		int16(v1.Curve_CURVE_SECP256K1), sigB.R, pubB, sigB.MsgHash); got != 1 {
		t.Fatalf("cross-key newcomer edge rows = %d, want 1 (B's colliding sig recorded)", got)
	}
}

func TestApplyIngestCrossKeyReuseBrokenIngesterStillEnqueued(t *testing.T) {
	resetSigsAndKeys(t)
	s := newBareStore()
	ctx := context.Background()
	const nonceR = int64(1)<<50 + 67
	const nonceOther = int64(1)<<50 + 71
	sigA := testsig.ECDSANonce(t, nonceR, 11)
	sigB := testsig.ECDSANonce(t, nonceR, 13)
	sigBOther := testsig.ECDSANonce(t, nonceOther, 17)
	if !bytes.Equal(sigA.R, sigB.R) {
		t.Fatalf("test setup: shared nonce must give same r")
	}
	if bytes.Equal(sigBOther.R, sigA.R) {
		t.Fatalf("test setup: B's unrelated sighting must not collide with r")
	}
	pubA, pubB := []byte("pubkey-brokeningester-A"), []byte("pubkey-brokeningester-B")
	keyA, err := s.GetOrCreateKeyID(ctx, pubA, v1.Curve_CURVE_SECP256K1, v1.Algo_ALGO_ECDSA)
	if err != nil {
		t.Fatalf("GetOrCreateKeyID A: %v", err)
	}
	keyB, err := s.GetOrCreateKeyID(ctx, pubB, v1.Curve_CURVE_SECP256K1, v1.Algo_ALGO_ECDSA)
	if err != nil {
		t.Fatalf("GetOrCreateKeyID B: %v", err)
	}
	ingest := func(pub []byte, keyID int64, sig testsig.Sig, seq int64) {
		t.Helper()
		if _, _, err := ingestAndDrain(t, s, ctx, pgstore.IngestUpdate{
			Pubkey: pub, KeyID: keyID, Source: testSource,
			Curve: v1.Curve_CURVE_SECP256K1, Algo: v1.Algo_ALGO_ECDSA,
			Sigs: []pgstore.SigInsert{{R: sig.R, S: sig.S, MsgHash: sig.MsgHash, IngestSeq: seq}},
		}); err != nil {
			t.Fatalf("ApplyIngest: %v", err)
		}
	}
	ingest(pubA, keyA, sigA, 1)
	ingest(pubB, keyB, sigBOther, 2)
	markRecovered(t, pubB, []byte("dB"))
	ingest(pubB, keyB, sigB, 3)

	rows := pendingReuseRows(t)
	if len(rows) != 1 || !bytes.Equal(rows[0], sigA.R) {
		t.Fatalf("pending_reuse = %x, want exactly [%x] (a broken ingester's cross-key collision must still enqueue)", rows, sigA.R)
	}
	if got := countRows(t,
		`SELECT count(*) FROM bn.nonce_reuse_members WHERE curve=$1 AND r=$2 AND pubkey=$3 AND msg_hash=$4`,
		int16(v1.Curve_CURVE_SECP256K1), sigB.R, pubB, sigB.MsgHash); got != 1 {
		t.Fatalf("cross-key newcomer edge rows = %d, want 1 (broken B's colliding sig recorded)", got)
	}
}

func TestApplyIngestReDeliveredSignatureNotReuse(t *testing.T) {
	resetSigsAndKeys(t)
	s := newBareStore()
	ctx := context.Background()
	const bigNonce = int64(1)<<50 + 23
	sig := testsig.ECDSANonce(t, bigNonce, 11)
	pubkey := []byte("pubkey-redeliver")
	keyID, err := s.GetOrCreateKeyID(ctx, pubkey, v1.Curve_CURVE_SECP256K1, v1.Algo_ALGO_ECDSA)
	if err != nil {
		t.Fatalf("GetOrCreateKeyID: %v", err)
	}
	ingest := func(seq int64) {
		t.Helper()
		if _, _, err := ingestAndDrain(t, s, ctx, pgstore.IngestUpdate{
			Pubkey: pubkey, KeyID: keyID, Source: testSource,
			Curve: v1.Curve_CURVE_SECP256K1, Algo: v1.Algo_ALGO_ECDSA,
			Sigs: []pgstore.SigInsert{{R: sig.R, S: sig.S, MsgHash: sig.MsgHash, IngestSeq: seq}},
		}); err != nil {
			t.Fatalf("ApplyIngest: %v", err)
		}
	}
	ingest(1)
	ingest(2)

	if rows := pendingReuseRows(t); len(rows) != 0 {
		t.Fatalf("pending_reuse = %x, want empty: a re-delivered signature is not nonce reuse", rows)
	}
	if got := countRows(t,
		`SELECT count(*) FROM bn.nonce_reuse_members WHERE curve=$1 AND r=$2`,
		int16(v1.Curve_CURVE_SECP256K1), sig.R); got != 0 {
		t.Fatalf("nonce_reuse_members = %d, want 0 (a re-delivery is not reuse)", got)
	}
}

func TestApplyIngestReDeliveryLowerSeqNotReuse(t *testing.T) {
	resetSigsAndKeys(t)
	s := newBareStore()
	ctx := context.Background()
	const bigNonce = int64(1)<<50 + 41
	sig := testsig.ECDSANonce(t, bigNonce, 11)
	pubkey := []byte("pubkey-redeliver-lowseq")
	keyID, err := s.GetOrCreateKeyID(ctx, pubkey, v1.Curve_CURVE_SECP256K1, v1.Algo_ALGO_ECDSA)
	if err != nil {
		t.Fatalf("GetOrCreateKeyID: %v", err)
	}
	ingest := func(seq int64) {
		t.Helper()
		if _, _, err := ingestAndDrain(t, s, ctx, pgstore.IngestUpdate{
			Pubkey: pubkey, KeyID: keyID, Source: testSource,
			Curve: v1.Curve_CURVE_SECP256K1, Algo: v1.Algo_ALGO_ECDSA,
			Sigs: []pgstore.SigInsert{{R: sig.R, S: sig.S, MsgHash: sig.MsgHash, IngestSeq: seq}},
		}); err != nil {
			t.Fatalf("ApplyIngest: %v", err)
		}
	}
	ingest(100)
	ingest(5)

	if rows := pendingReuseRows(t); len(rows) != 0 {
		t.Fatalf("pending_reuse = %x, want empty: a lower-seq re-delivery is still a re-delivery", rows)
	}
	if got := countRows(t,
		`SELECT count(*) FROM bn.nonce_reuse_members WHERE curve=$1 AND r=$2`,
		int16(v1.Curve_CURVE_SECP256K1), sig.R); got != 0 {
		t.Fatalf("nonce_reuse_members = %d, want 0 (lower-seq re-delivery is not reuse)", got)
	}
}

func TestApplyIngestMixedReDeliveryAndNewReuse(t *testing.T) {
	resetSigsAndKeys(t)
	s := newBareStore()
	ctx := context.Background()
	const nonceX = int64(1)<<50 + 31
	const nonceY = int64(1)<<50 + 37
	sigX := testsig.ECDSANonce(t, nonceX, 11)
	sigY1 := testsig.ECDSANonce(t, nonceY, 21)
	sigY2 := testsig.ECDSANonce(t, nonceY, 22)
	if bytes.Equal(sigX.R, sigY1.R) {
		t.Fatalf("test setup: rX and rY must differ")
	}
	if !bytes.Equal(sigY1.R, sigY2.R) {
		t.Fatalf("test setup: sigY1/sigY2 must share r (same nonce)")
	}
	pubkey := []byte("pubkey-mixed")
	keyID, err := s.GetOrCreateKeyID(ctx, pubkey, v1.Curve_CURVE_SECP256K1, v1.Algo_ALGO_ECDSA)
	if err != nil {
		t.Fatalf("GetOrCreateKeyID: %v", err)
	}
	ingest := func(sigs ...pgstore.SigInsert) {
		t.Helper()
		if _, _, err := ingestAndDrain(t, s, ctx, pgstore.IngestUpdate{
			Pubkey: pubkey, KeyID: keyID, Source: testSource,
			Curve: v1.Curve_CURVE_SECP256K1, Algo: v1.Algo_ALGO_ECDSA, Sigs: sigs,
		}); err != nil {
			t.Fatalf("ApplyIngest: %v", err)
		}
	}
	ingest(
		pgstore.SigInsert{R: sigX.R, S: sigX.S, MsgHash: sigX.MsgHash, IngestSeq: 1},
		pgstore.SigInsert{R: sigY1.R, S: sigY1.S, MsgHash: sigY1.MsgHash, IngestSeq: 2},
	)
	ingest(
		pgstore.SigInsert{R: sigX.R, S: sigX.S, MsgHash: sigX.MsgHash, IngestSeq: 3},
		pgstore.SigInsert{R: sigY2.R, S: sigY2.S, MsgHash: sigY2.MsgHash, IngestSeq: 4},
	)

	rows := pendingReuseRows(t)
	if len(rows) != 1 || !bytes.Equal(rows[0], sigY1.R) {
		t.Fatalf("pending_reuse = %x, want exactly [%x] (only the new reuse rY)", rows, sigY1.R)
	}
	if got := countRows(t,
		`SELECT count(*) FROM bn.nonce_reuse_members WHERE curve=$1 AND r=$2`,
		int16(v1.Curve_CURVE_SECP256K1), sigX.R); got != 0 {
		t.Fatalf("nonce_reuse_members for re-delivered rX = %d, want 0", got)
	}
	if got := countRows(t,
		`SELECT count(*) FROM bn.nonce_reuse_members WHERE curve=$1 AND r=$2 AND pubkey=$3 AND msg_hash=$4`,
		int16(v1.Curve_CURVE_SECP256K1), sigY2.R, pubkey, sigY2.MsgHash); got != 1 {
		t.Fatalf("newcomer edge for new reuse (rY, msg22) = %d, want 1", got)
	}
}
