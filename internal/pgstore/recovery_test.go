package pgstore_test

import (
	"bytes"
	"context"
	"io"
	"log/slog"
	"testing"
	"time"

	"bn/internal/pgstore"
	"bn/internal/reuse"
	"bn/internal/testsig"
	v1 "bn/schemas/gen/go/biased_nonces/v1"
)

const secp = v1.Curve_CURVE_SECP256K1

func testSolver() pgstore.ComponentSolveFunc {
	return reuse.NewComponentSolver(64, reuse.InlineSeedBudget, slog.New(slog.NewTextHandler(io.Discard, nil)))
}

func failSolve(t *testing.T) pgstore.ComponentSolveFunc {
	return func(m []pgstore.ReuseMember) ([]pgstore.NonceReuseFinding, []pgstore.SharedNonceRecovery, int, error) {
		t.Helper()
		t.Fatalf("solve invoked with %d members, want no invocation", len(m))
		return nil, nil, 0, nil
	}
}

func ingestECDSA(t *testing.T, s *pgstore.Store, pubkey []byte, keyID int64, sig testsig.Sig, seq int64) {
	t.Helper()
	if _, _, err := ingestAndDrain(t, s, context.Background(), pgstore.IngestUpdate{
		Pubkey: pubkey, KeyID: keyID, Source: testSource,
		Curve: secp, Algo: v1.Algo_ALGO_ECDSA,
		Sigs: []pgstore.SigInsert{{R: sig.R, S: sig.S, MsgHash: sig.MsgHash, IngestSeq: seq}},
	}); err != nil {
		t.Fatalf("ApplyIngest seq=%d: %v", seq, err)
	}
}

func keyStatusPriv(t *testing.T, pubkey []byte) (int16, []byte) {
	t.Helper()
	var status int16
	var priv []byte
	if err := pool.QueryRow(context.Background(),
		"SELECT status, recovered_private_key FROM bn.keys WHERE pubkey=$1 LIMIT 1", pubkey).
		Scan(&status, &priv); err != nil {
		t.Fatalf("read key status (pubkey=%x): %v", pubkey, err)
	}
	return status, priv
}

func TestProcessNextPendingReuseEmptyQueue(t *testing.T) {
	reset(t)
	s := newBareStore()
	processed, tr, _, err := s.ProcessNextPendingReuse(context.Background(), failSolve(t), pgstore.NewReuseSolveMemo())
	if err != nil {
		t.Fatalf("ProcessNextPendingReuse: %v", err)
	}
	if processed {
		t.Fatalf("processed=true on empty queue, want false")
	}
	if len(tr) != 0 {
		t.Fatalf("empty queue reported %v transitions, want none", tr)
	}
}

func TestProcessNextPendingReuseIntraKeyDupNonceCause2(t *testing.T) {
	resetSigsAndKeys(t)
	s := newBareStore()
	ctx := context.Background()

	const d, k = 0xDEAD, 0x7777
	sig1 := testsig.ECDSANonceKey(t, d, k, 11)
	sig2 := testsig.ECDSANonceKey(t, d, k, 13)
	if !bytes.Equal(sig1.Sig.R, sig2.Sig.R) {
		t.Fatalf("test setup: same key+nonce must give same r")
	}
	pubkey := sig1.Pubkey
	keyID, err := s.GetOrCreateKeyID(ctx, pubkey, secp, v1.Algo_ALGO_ECDSA)
	if err != nil {
		t.Fatalf("GetOrCreateKeyID: %v", err)
	}
	ingestECDSA(t, s, pubkey, keyID, sig1.Sig, 1)
	ingestECDSA(t, s, pubkey, keyID, sig2.Sig, 2)

	drained, tr, err := reuse.DrainPending(ctx, s, testSolver(), pgstore.NewReuseSolveMemo())
	if err != nil {
		t.Fatalf("DrainPending: %v", err)
	}
	if drained != 1 {
		t.Fatalf("drained %d components, want 1", drained)
	}
	if tr[pgstore.CauseDupNonce] != 1 || len(tr) != 1 {
		t.Fatalf("transitions = %v, want exactly {CauseDupNonce: 1}", tr)
	}
	status, priv := keyStatusPriv(t, pubkey)
	if status != 2 {
		t.Fatalf("key status = %d, want 2 (BROKEN)", status)
	}
	if !bytes.Equal(priv, sig1.Priv) {
		t.Fatalf("recovered priv = %x, want planted key %x", priv, sig1.Priv)
	}
	if got := keyBreakClasses(t, pubkey); !eqInts(got, []int{2}) {
		t.Fatalf("key_break_class = %v, want [2] (intra_key_reuse)", got)
	}
	if rows := pendingReuseRows(t); len(rows) != 0 {
		t.Fatalf("pending_reuse has %d rows after drain, want 0", len(rows))
	}
}

func TestProcessNextPendingReuseCrossKeyLever(t *testing.T) {
	resetSigsAndKeys(t)
	s := newBareStore()
	ctx := context.Background()

	const k = 0x5151
	a := testsig.ECDSANonceKey(t, 0xA1, k, 11)
	b := testsig.ECDSANonceKey(t, 0xB2, k, 13)
	if !bytes.Equal(a.Sig.R, b.Sig.R) {
		t.Fatalf("test setup: shared nonce must give same r")
	}
	keyA, err := s.GetOrCreateKeyID(ctx, a.Pubkey, secp, v1.Algo_ALGO_ECDSA)
	if err != nil {
		t.Fatalf("GetOrCreateKeyID A: %v", err)
	}
	keyB, err := s.GetOrCreateKeyID(ctx, b.Pubkey, secp, v1.Algo_ALGO_ECDSA)
	if err != nil {
		t.Fatalf("GetOrCreateKeyID B: %v", err)
	}
	ingestECDSA(t, s, a.Pubkey, keyA, a.Sig, 1)
	ingestECDSA(t, s, b.Pubkey, keyB, b.Sig, 2)
	markRecovered(t, a.Pubkey, a.Priv)

	drained, tr, err := reuse.DrainPending(ctx, s, testSolver(), pgstore.NewReuseSolveMemo())
	if err != nil {
		t.Fatalf("DrainPending: %v", err)
	}
	if drained != 1 {
		t.Fatalf("drained %d components, want 1", drained)
	}
	if tr[pgstore.CauseSharedNonce] != 1 || len(tr) != 1 {
		t.Fatalf("transitions = %v, want exactly {CauseSharedNonce: 1}", tr)
	}
	status, priv := keyStatusPriv(t, b.Pubkey)
	if status != 2 {
		t.Fatalf("key B status = %d, want 2 (BROKEN)", status)
	}
	if !bytes.Equal(priv, b.Priv) {
		t.Fatalf("recovered B priv = %x, want planted %x", priv, b.Priv)
	}
	if got := keyBreakClasses(t, b.Pubkey); !eqInts(got, []int{4}) {
		t.Fatalf("key B key_break_class = %v, want [4] (cross_key_reuse)", got)
	}
	if rows := pendingReuseRows(t); len(rows) != 0 {
		t.Fatalf("pending_reuse has %d rows after drain, want 0", len(rows))
	}
}

func TestProcessNextPendingReuseSeedlessCycle(t *testing.T) {
	resetSigsAndKeys(t)
	s := newBareStore()
	ctx := context.Background()

	const d1, d2 = 0x11, 0x22
	const k1, k2 = 0x3333, 0x4444
	a := testsig.ECDSANonceKey(t, d1, k1, 101)
	b := testsig.ECDSANonceKey(t, d2, k1, 102)
	c := testsig.ECDSANonceKey(t, d2, k2, 103)
	e := testsig.ECDSANonceKey(t, d1, k2, 104)
	if bytes.Equal(a.Sig.R, c.Sig.R) {
		t.Fatalf("test setup: the two nonces must give distinct r")
	}
	pub1, pub2 := a.Pubkey, b.Pubkey
	key1, err := s.GetOrCreateKeyID(ctx, pub1, secp, v1.Algo_ALGO_ECDSA)
	if err != nil {
		t.Fatalf("GetOrCreateKeyID K1: %v", err)
	}
	key2, err := s.GetOrCreateKeyID(ctx, pub2, secp, v1.Algo_ALGO_ECDSA)
	if err != nil {
		t.Fatalf("GetOrCreateKeyID K2: %v", err)
	}
	ingestECDSA(t, s, pub1, key1, a.Sig, 1)
	ingestECDSA(t, s, pub2, key2, b.Sig, 2)
	ingestECDSA(t, s, pub2, key2, c.Sig, 3)
	ingestECDSA(t, s, pub1, key1, e.Sig, 4)

	drained, tr, err := reuse.DrainPending(ctx, s, testSolver(), pgstore.NewReuseSolveMemo())
	if err != nil {
		t.Fatalf("DrainPending: %v", err)
	}
	if drained != 2 {
		t.Fatalf("drained %d points, want 2 (both queued nonces, second a no-op)", drained)
	}
	if tr[pgstore.CauseSharedNonce] != 2 || len(tr) != 1 {
		t.Fatalf("transitions = %v, want exactly {CauseSharedNonce: 2}", tr)
	}
	for _, want := range []struct {
		pubkey, priv []byte
		label        string
	}{{pub1, a.Priv, "K1"}, {pub2, b.Priv, "K2"}} {
		status, priv := keyStatusPriv(t, want.pubkey)
		if status != 2 {
			t.Fatalf("%s status = %d, want 2 (BROKEN)", want.label, status)
		}
		if !bytes.Equal(priv, want.priv) {
			t.Fatalf("%s recovered priv = %x, want %x", want.label, priv, want.priv)
		}
		if got := keyBreakClasses(t, want.pubkey); !eqInts(got, []int{4}) {
			t.Fatalf("%s key_break_class = %v, want [4] (cross_key_reuse)", want.label, got)
		}
	}
	if rows := pendingReuseRows(t); len(rows) != 0 {
		t.Fatalf("pending_reuse has %d rows after drain, want 0", len(rows))
	}
}

func TestProcessNextPendingReuseReDrainsAfterExternalBreak(t *testing.T) {
	resetSigsAndKeys(t)
	s := newBareStore()
	ctx := context.Background()

	const k = 0x6262
	a := testsig.ECDSANonceKey(t, 0xA7, k, 21)
	b := testsig.ECDSANonceKey(t, 0xB8, k, 23)
	keyA, err := s.GetOrCreateKeyID(ctx, a.Pubkey, secp, v1.Algo_ALGO_ECDSA)
	if err != nil {
		t.Fatalf("GetOrCreateKeyID A: %v", err)
	}
	keyB, err := s.GetOrCreateKeyID(ctx, b.Pubkey, secp, v1.Algo_ALGO_ECDSA)
	if err != nil {
		t.Fatalf("GetOrCreateKeyID B: %v", err)
	}
	ingestECDSA(t, s, a.Pubkey, keyA, a.Sig, 1)
	ingestECDSA(t, s, b.Pubkey, keyB, b.Sig, 2)

	drained, tr, err := reuse.DrainPending(ctx, s, testSolver(), pgstore.NewReuseSolveMemo())
	if err != nil {
		t.Fatalf("DrainPending #1: %v", err)
	}
	if drained != 1 {
		t.Fatalf("first drain processed %d, want 1", drained)
	}
	if len(tr) != 0 {
		t.Fatalf("empty drain reported %v transitions, want none (nothing recovered)", tr)
	}
	if st, _ := keyStatusPriv(t, b.Pubkey); st != 1 {
		t.Fatalf("B status after empty drain = %d, want 1 (still ACTIVE)", st)
	}
	if rows := pendingReuseRows(t); len(rows) != 0 {
		t.Fatalf("pending after empty drain = %d, want 0", len(rows))
	}

	dup1 := testsig.ECDSANonceKey(t, 0xA7, 0x9191, 41)
	dup2 := testsig.ECDSANonceKey(t, 0xA7, 0x9191, 43)
	if _, _, err := ingestAndDrain(t, s, ctx, pgstore.IngestUpdate{
		Pubkey: a.Pubkey, KeyID: keyA, Source: testSource, Curve: secp, Algo: v1.Algo_ALGO_ECDSA,
		Sigs: []pgstore.SigInsert{
			{R: dup1.Sig.R, S: dup1.Sig.S, MsgHash: dup1.Sig.MsgHash, IngestSeq: 3},
			{R: dup2.Sig.R, S: dup2.Sig.S, MsgHash: dup2.Sig.MsgHash, IngestSeq: 4},
		},
		Recovered:      a.Priv,
		RecoveredCause: pgstore.CauseDupNonce,
		ExhibitedClasses: []pgstore.ClassFinding{{
			Class: pgstore.BreakClassFor(pgstore.CauseDupNonce),
			Sigs: []pgstore.SignatureRef{
				{R: dup1.Sig.R, MsgHash: dup1.Sig.MsgHash},
				{R: dup2.Sig.R, MsgHash: dup2.Sig.MsgHash},
			},
		}},
	}); err != nil {
		t.Fatalf("inline dup-nonce break of A: %v", err)
	}
	if rows := pendingReuseRows(t); len(rows) != 1 || !bytes.Equal(rows[0], a.Sig.R) {
		t.Fatalf("pending after external break = %x, want re-enqueued [%x]", rows, a.Sig.R)
	}

	drained, tr, err = reuse.DrainPending(ctx, s, testSolver(), pgstore.NewReuseSolveMemo())
	if err != nil {
		t.Fatalf("DrainPending #2: %v", err)
	}
	if drained != 1 {
		t.Fatalf("second drain processed %d, want 1", drained)
	}
	if tr[pgstore.CauseSharedNonce] != 1 || len(tr) != 1 {
		t.Fatalf("re-drain transitions = %v, want exactly {CauseSharedNonce: 1} (B levered by A)", tr)
	}
	if st, priv := keyStatusPriv(t, b.Pubkey); st != 2 || !bytes.Equal(priv, b.Priv) {
		t.Fatalf("B after re-drain = (status %d, priv %x), want (2, %x)", st, priv, b.Priv)
	}
	if got := keyBreakClasses(t, b.Pubkey); !eqInts(got, []int{4}) {
		t.Fatalf("B key_break_class = %v, want [4] (cross_key_reuse)", got)
	}
	if rows := pendingReuseRows(t); len(rows) != 0 {
		t.Fatalf("pending after re-drain = %d, want 0", len(rows))
	}
}

func TestProcessNextPendingReuseBrokenOwnerIntraKeySkipStillLevers(t *testing.T) {
	resetSigsAndKeys(t)
	s := newBareStore()
	ctx := context.Background()

	const k = 0x7373
	a1 := testsig.ECDSANonceKey(t, 0xA3, k, 31)
	a2 := testsig.ECDSANonceKey(t, 0xA3, k, 37)
	b := testsig.ECDSANonceKey(t, 0xB4, k, 33)
	if !bytes.Equal(a1.Sig.R, a2.Sig.R) || !bytes.Equal(a1.Sig.R, b.Sig.R) {
		t.Fatalf("test setup: all three must share r (same nonce)")
	}
	keyA, err := s.GetOrCreateKeyID(ctx, a1.Pubkey, secp, v1.Algo_ALGO_ECDSA)
	if err != nil {
		t.Fatalf("GetOrCreateKeyID A: %v", err)
	}
	keyB, err := s.GetOrCreateKeyID(ctx, b.Pubkey, secp, v1.Algo_ALGO_ECDSA)
	if err != nil {
		t.Fatalf("GetOrCreateKeyID B: %v", err)
	}
	ingestECDSA(t, s, a1.Pubkey, keyA, a1.Sig, 1)
	markRecovered(t, a1.Pubkey, a1.Priv)
	ingestECDSA(t, s, a1.Pubkey, keyA, a2.Sig, 2)
	ingestECDSA(t, s, b.Pubkey, keyB, b.Sig, 3)

	if got := countRows(t,
		`SELECT count(*) FROM bn.nonce_reuse_members WHERE curve=$1 AND r=$2 AND pubkey=$3`,
		int16(secp), a1.Sig.R, a1.Pubkey); got != 0 {
		t.Fatalf("K ingest-time edges = %d, want 0 (first sighting writes none; intra-key skipped)", got)
	}
	if rows := pendingReuseRows(t); len(rows) != 1 || !bytes.Equal(rows[0], b.Sig.R) {
		t.Fatalf("pending_reuse = %x, want exactly [%x] (partner's cross-key enqueue only)", rows, b.Sig.R)
	}

	drained, tr, err := reuse.DrainPending(ctx, s, testSolver(), pgstore.NewReuseSolveMemo())
	if err != nil {
		t.Fatalf("DrainPending: %v", err)
	}
	if drained != 1 {
		t.Fatalf("drained %d components, want 1", drained)
	}
	if tr[pgstore.CauseSharedNonce] != 1 || len(tr) != 1 {
		t.Fatalf("transitions = %v, want exactly {CauseSharedNonce: 1} (partner levered by broken K)", tr)
	}
	status, priv := keyStatusPriv(t, b.Pubkey)
	if status != 2 || !bytes.Equal(priv, b.Priv) {
		t.Fatalf("partner after drain = (status %d, priv %x), want (2, %x)", status, priv, b.Priv)
	}
	if got := keyBreakClasses(t, b.Pubkey); !eqInts(got, []int{4}) {
		t.Fatalf("partner key_break_class = %v, want [4] (cross_key_reuse)", got)
	}
	if got := countRows(t,
		`SELECT count(*) FROM bn.nonce_reuse_members WHERE curve=$1 AND r=$2 AND pubkey=$3`,
		int16(secp), a1.Sig.R, a1.Pubkey); got != 2 {
		t.Fatalf("K owner edges after drain = %d, want 2 (both sigs backfilled, incl. the skipped one)", got)
	}
	if rows := pendingReuseRows(t); len(rows) != 0 {
		t.Fatalf("pending_reuse after drain = %d, want 0", len(rows))
	}
}

func countingSolver(count *int) pgstore.ComponentSolveFunc {
	base := testSolver()
	return func(m []pgstore.ReuseMember) ([]pgstore.NonceReuseFinding, []pgstore.SharedNonceRecovery, int, error) {
		*count++
		return base(m)
	}
}

type bridgedComponent struct {
	bridgeKeyID  int64
	bridgePubkey []byte
	bridgePriv   []byte
	rN1, rN2     []byte
	n1Disc       int64
	n2Disc       int64
	ownerN1      testsig.Keyed
	ownerN2      testsig.Keyed
}

func setupBridgedComponent(t *testing.T, s *pgstore.Store, ctx context.Context) bridgedComponent {
	t.Helper()
	const kA, kBridge, kC = 0xA0, 0xB0, 0xC0
	const n1, n2 = 0x71, 0x72
	a := testsig.ECDSANonceKey(t, kA, n1, 1)
	bn1 := testsig.ECDSANonceKey(t, kBridge, n1, 2)
	c := testsig.ECDSANonceKey(t, kC, n2, 3)
	bn2 := testsig.ECDSANonceKey(t, kBridge, n2, 4)
	keyA, err := s.GetOrCreateKeyID(ctx, a.Pubkey, secp, v1.Algo_ALGO_ECDSA)
	if err != nil {
		t.Fatalf("bridged: keyA: %v", err)
	}
	keyBridge, err := s.GetOrCreateKeyID(ctx, bn1.Pubkey, secp, v1.Algo_ALGO_ECDSA)
	if err != nil {
		t.Fatalf("bridged: keyBridge: %v", err)
	}
	keyC, err := s.GetOrCreateKeyID(ctx, c.Pubkey, secp, v1.Algo_ALGO_ECDSA)
	if err != nil {
		t.Fatalf("bridged: keyC: %v", err)
	}
	ingestECDSA(t, s, a.Pubkey, keyA, a.Sig, 1)
	ingestECDSA(t, s, bn1.Pubkey, keyBridge, bn1.Sig, 2)
	ingestECDSA(t, s, c.Pubkey, keyC, c.Sig, 3)
	ingestECDSA(t, s, bn2.Pubkey, keyBridge, bn2.Sig, 4)
	if rows := pendingReuseRows(t); len(rows) != 2 {
		t.Fatalf("bridged setup: pending = %d rows, want 2 points", len(rows))
	}
	return bridgedComponent{
		bridgeKeyID: keyBridge, bridgePubkey: bn1.Pubkey, bridgePriv: bn1.Priv,
		rN1: a.Sig.R, rN2: c.Sig.R, n1Disc: n1, n2Disc: n2,
		ownerN1: a, ownerN2: c,
	}
}

func (b bridgedComponent) siblingNonceDisc(t *testing.T, r []byte) int64 {
	t.Helper()
	switch {
	case bytes.Equal(r, b.rN1):
		return b.n1Disc
	case bytes.Equal(r, b.rN2):
		return b.n2Disc
	default:
		t.Fatalf("sibling r %x matches neither point (n1=%x n2=%x)", r, b.rN1, b.rN2)
		return 0
	}
}

func TestProcessNextPendingReuseMemoSolvesComponentOnce(t *testing.T) {
	resetSigsAndKeys(t)
	s := newBareStore()
	ctx := context.Background()

	const d1, d2 = 0x11, 0x22
	const k1, k2 = 0x3333, 0x4444
	a := testsig.ECDSANonceKey(t, d1, k1, 101)
	b := testsig.ECDSANonceKey(t, d2, k1, 102)
	c := testsig.ECDSANonceKey(t, d2, k2, 103)
	e := testsig.ECDSANonceKey(t, d1, k2, 104)
	pub1, pub2 := a.Pubkey, b.Pubkey
	key1, err := s.GetOrCreateKeyID(ctx, pub1, secp, v1.Algo_ALGO_ECDSA)
	if err != nil {
		t.Fatalf("GetOrCreateKeyID K1: %v", err)
	}
	key2, err := s.GetOrCreateKeyID(ctx, pub2, secp, v1.Algo_ALGO_ECDSA)
	if err != nil {
		t.Fatalf("GetOrCreateKeyID K2: %v", err)
	}
	ingestECDSA(t, s, pub1, key1, a.Sig, 1)
	ingestECDSA(t, s, pub2, key2, b.Sig, 2)
	ingestECDSA(t, s, pub2, key2, c.Sig, 3)
	ingestECDSA(t, s, pub1, key1, e.Sig, 4)
	if rows := pendingReuseRows(t); len(rows) != 2 {
		t.Fatalf("pending_reuse = %d rows, want 2 queued nonces", len(rows))
	}

	solves := 0
	drained, tr, err := reuse.DrainPending(ctx, s, countingSolver(&solves), pgstore.NewReuseSolveMemo())
	if err != nil {
		t.Fatalf("DrainPending: %v", err)
	}
	if drained != 2 {
		t.Fatalf("drained %d points, want 2 (both queued nonces)", drained)
	}
	if solves != 1 {
		t.Fatalf("component solved %d times, want 1 (the memo must skip the second queued point)", solves)
	}
	if tr[pgstore.CauseSharedNonce] != 2 || len(tr) != 1 {
		t.Fatalf("transitions = %v, want exactly {CauseSharedNonce: 2}", tr)
	}
	for _, want := range []struct{ pubkey, priv []byte }{{pub1, a.Priv}, {pub2, b.Priv}} {
		if st, priv := keyStatusPriv(t, want.pubkey); st != 2 || !bytes.Equal(priv, want.priv) {
			t.Fatalf("key %x = (status %d, priv %x), want broken with %x", want.pubkey, st, priv, want.priv)
		}
	}
}

func TestProcessNextPendingReuseMemoReSolvesAfterExternalBreak(t *testing.T) {
	resetSigsAndKeys(t)
	s := newBareStore()
	ctx := context.Background()
	memo := pgstore.NewReuseSolveMemo()
	solves := 0
	solver := countingSolver(&solves)
	bc := setupBridgedComponent(t, s, ctx)

	if _, _, _, err := s.ProcessNextPendingReuse(ctx, solver, memo); err != nil {
		t.Fatalf("first claim: %v", err)
	}
	if solves != 1 {
		t.Fatalf("first claim solved %d times, want 1", solves)
	}
	rows := pendingReuseRows(t)
	if len(rows) != 1 {
		t.Fatalf("after first claim pending = %d, want 1 (the memoised sibling)", len(rows))
	}
	sibling := rows[0]

	owner := bc.ownerN2
	if bytes.Equal(sibling, bc.rN1) {
		owner = bc.ownerN1
	}
	markRecovered(t, owner.Pubkey, owner.Priv)

	if _, _, _, err := s.ProcessNextPendingReuse(ctx, solver, memo); err != nil {
		t.Fatalf("second claim: %v", err)
	}
	if solves != 2 {
		t.Fatalf("re-solve count = %d, want 2 (an external break must invalidate the memo, not skip)", solves)
	}
	if st, priv := keyStatusPriv(t, bc.bridgePubkey); st != 2 || !bytes.Equal(priv, bc.bridgePriv) {
		t.Fatalf("Bridge after re-solve = (status %d, priv %x), want shared-nonce recovered (2, %x)", st, priv, bc.bridgePriv)
	}
}

func TestProcessNextPendingReuseMemoReSolvesOnNewLeveringEdge(t *testing.T) {
	resetSigsAndKeys(t)
	s := newBareStore()
	ctx := context.Background()
	memo := pgstore.NewReuseSolveMemo()
	solves := 0
	solver := countingSolver(&solves)
	bc := setupBridgedComponent(t, s, ctx)

	if _, _, _, err := s.ProcessNextPendingReuse(ctx, solver, memo); err != nil {
		t.Fatalf("first claim: %v", err)
	}
	if solves != 1 {
		t.Fatalf("first claim solved %d times, want 1", solves)
	}
	rows := pendingReuseRows(t)
	if len(rows) != 1 {
		t.Fatalf("after first claim pending = %d, want 1 (the memoised sibling)", len(rows))
	}
	sibling := rows[0]

	nw := testsig.ECDSANonceKey(t, 0xD0, bc.siblingNonceDisc(t, sibling), 7)
	keyD, err := s.GetOrCreateKeyID(ctx, nw.Pubkey, secp, v1.Algo_ALGO_ECDSA)
	if err != nil {
		t.Fatalf("GetOrCreateKeyID new key: %v", err)
	}
	ingestECDSA(t, s, nw.Pubkey, keyD, nw.Sig, 7)
	markRecovered(t, nw.Pubkey, nw.Priv)

	if _, _, _, err := s.ProcessNextPendingReuse(ctx, solver, memo); err != nil {
		t.Fatalf("second claim: %v", err)
	}
	if solves != 2 {
		t.Fatalf("re-solve count = %d, want 2 (a new edge must invalidate the memo, not skip)", solves)
	}
	if st, priv := keyStatusPriv(t, bc.bridgePubkey); st != 2 || !bytes.Equal(priv, bc.bridgePriv) {
		t.Fatalf("Bridge after re-solve = (status %d, priv %x), want shared-nonce recovered (2, %x)", st, priv, bc.bridgePriv)
	}
}

func TestProcessNextPendingReuseMemoReSolvesOnSameKeyDupNonceEdge(t *testing.T) {
	resetSigsAndKeys(t)
	s := newBareStore()
	ctx := context.Background()
	memo := pgstore.NewReuseSolveMemo()
	solves := 0
	solver := countingSolver(&solves)
	bc := setupBridgedComponent(t, s, ctx)

	if _, _, _, err := s.ProcessNextPendingReuse(ctx, solver, memo); err != nil {
		t.Fatalf("first claim: %v", err)
	}
	if solves != 1 {
		t.Fatalf("first claim solved %d times, want 1", solves)
	}
	rows := pendingReuseRows(t)
	if len(rows) != 1 {
		t.Fatalf("after first claim pending = %d, want 1 (the memoised sibling)", len(rows))
	}
	sibling := rows[0]
	if st, _ := keyStatusPriv(t, bc.bridgePubkey); st != 1 {
		t.Fatalf("Bridge status after first solve = %d, want 1 (ACTIVE)", st)
	}

	dup := testsig.ECDSANonceKey(t, 0xB0, bc.siblingNonceDisc(t, sibling), 9)
	ingestECDSA(t, s, bc.bridgePubkey, bc.bridgeKeyID, dup.Sig, 9)

	if _, tr, _, err := s.ProcessNextPendingReuse(ctx, solver, memo); err != nil {
		t.Fatalf("second claim: %v", err)
	} else if tr[pgstore.CauseDupNonce] != 1 {
		t.Fatalf("re-solve transitions = %v, want at least {CauseDupNonce: 1} (the memo must not skip the dup edge)", tr)
	}
	if solves != 2 {
		t.Fatalf("re-solve count = %d, want 2 (a same-key dup edge must invalidate the memo, not skip)", solves)
	}
	if st, priv := keyStatusPriv(t, bc.bridgePubkey); st != 2 || !bytes.Equal(priv, bc.bridgePriv) {
		t.Fatalf("Bridge after re-solve = (status %d, priv %x), want dup-nonce recovered (2, %x)", st, priv, bc.bridgePriv)
	}
}

func TestListenReuseWakesOnNotify(t *testing.T) {
	reset(t)
	s := newBareStore()
	ctx := context.Background()
	l, err := s.ListenReuse(ctx, discardLogger())
	if err != nil {
		t.Fatalf("ListenReuse: %v", err)
	}
	defer l.Close()

	if _, err := pool.Exec(ctx, "NOTIFY reuse"); err != nil {
		t.Fatalf("NOTIFY reuse: %v", err)
	}
	if !recvWake(t, l.C(), 5*time.Second) {
		t.Fatal("doorbell did not receive the notification")
	}
}

func TestProcessNextPendingReuseSelfHealsOrphanOwner(t *testing.T) {
	resetSigsAndKeys(t)
	s := newBareStore()
	ctx := context.Background()

	const k = 0x7373
	a := testsig.ECDSANonceKey(t, 0xC1, k, 17)
	b := testsig.ECDSANonceKey(t, 0xD2, k, 19)
	if !bytes.Equal(a.Sig.R, b.Sig.R) {
		t.Fatalf("test setup: shared nonce must give same r")
	}

	const orphanKeyID = int64(999_999)
	if _, err := testRegistry.GetOrInsert(int16(secp), orphanKeyID, [][]byte{a.Sig.R}); err != nil {
		t.Fatalf("plant orphan registry owner: %v", err)
	}

	keyA, err := s.GetOrCreateKeyID(ctx, a.Pubkey, secp, v1.Algo_ALGO_ECDSA)
	if err != nil {
		t.Fatalf("GetOrCreateKeyID A: %v", err)
	}
	keyB, err := s.GetOrCreateKeyID(ctx, b.Pubkey, secp, v1.Algo_ALGO_ECDSA)
	if err != nil {
		t.Fatalf("GetOrCreateKeyID B: %v", err)
	}
	ingestECDSA(t, s, a.Pubkey, keyA, a.Sig, 1)
	ingestECDSA(t, s, b.Pubkey, keyB, b.Sig, 2)
	markRecovered(t, a.Pubkey, a.Priv)

	if n := countRows(t, `SELECT count(*) FROM bn.signatures WHERE key_id=$1`, orphanKeyID); n != 0 {
		t.Fatalf("test setup: orphan key must have no signatures, got %d", n)
	}

	drained, tr, err := reuse.DrainPending(ctx, s, testSolver(), pgstore.NewReuseSolveMemo())
	if err != nil {
		t.Fatalf("DrainPending must self-heal the orphan owner, not fail: %v", err)
	}
	if drained != 1 {
		t.Fatalf("drained %d components, want 1", drained)
	}
	if tr[pgstore.CauseSharedNonce] != 1 {
		t.Fatalf("transitions = %v, want a shared-nonce break (the component recovers "+
			"owner-free from the two stored newcomer edges)", tr)
	}
	status, priv := keyStatusPriv(t, b.Pubkey)
	if status != 2 {
		t.Fatalf("key B status = %d, want 2 (BROKEN)", status)
	}
	if !bytes.Equal(priv, b.Priv) {
		t.Fatalf("recovered B priv = %x, want planted %x", priv, b.Priv)
	}
	if rows := pendingReuseRows(t); len(rows) != 0 {
		t.Fatalf("pending_reuse has %d rows after drain, want 0 (a wedged queue never drains)", len(rows))
	}
}

func TestProcessNextPendingReuseSelfHealsPhantomOwnerWithSignature(t *testing.T) {
	resetSigsAndKeys(t)
	s := newBareStore()
	ctx := context.Background()

	const k = 0x7474
	owner := testsig.ECDSANonceKey(t, 0xE5, k, 31)
	a := testsig.ECDSANonceKey(t, 0xC3, k, 23)
	b := testsig.ECDSANonceKey(t, 0xD4, k, 29)
	if !bytes.Equal(a.Sig.R, b.Sig.R) || !bytes.Equal(a.Sig.R, owner.Sig.R) {
		t.Fatalf("test setup: shared nonce must give same r")
	}

	keyO, err := s.GetOrCreateKeyID(ctx, owner.Pubkey, secp, v1.Algo_ALGO_ECDSA)
	if err != nil {
		t.Fatalf("GetOrCreateKeyID owner: %v", err)
	}
	ingestECDSA(t, s, owner.Pubkey, keyO, owner.Sig, 1)

	keyA, err := s.GetOrCreateKeyID(ctx, a.Pubkey, secp, v1.Algo_ALGO_ECDSA)
	if err != nil {
		t.Fatalf("GetOrCreateKeyID A: %v", err)
	}
	keyB, err := s.GetOrCreateKeyID(ctx, b.Pubkey, secp, v1.Algo_ALGO_ECDSA)
	if err != nil {
		t.Fatalf("GetOrCreateKeyID B: %v", err)
	}
	ingestECDSA(t, s, a.Pubkey, keyA, a.Sig, 2)
	ingestECDSA(t, s, b.Pubkey, keyB, b.Sig, 3)
	markRecovered(t, a.Pubkey, a.Priv)

	if _, err := pool.Exec(ctx, `DELETE FROM bn.pubkeys WHERE key_id=$1`, keyO); err != nil {
		t.Fatalf("delete owner pubkey row: %v", err)
	}
	if n := countRows(t, `SELECT count(*) FROM bn.signatures WHERE key_id=$1`, keyO); n == 0 {
		t.Fatalf("test setup: phantom owner must retain its committed signature, got 0")
	}
	if n := countRows(t, `SELECT count(*) FROM bn.pubkeys WHERE key_id=$1`, keyO); n != 0 {
		t.Fatalf("test setup: phantom owner must have no pubkey row, got %d", n)
	}

	drained, tr, err := reuse.DrainPending(ctx, s, testSolver(), pgstore.NewReuseSolveMemo())
	if err != nil {
		t.Fatalf("DrainPending must self-heal the phantom owner, not fail: %v", err)
	}
	if drained != 1 {
		t.Fatalf("drained %d components, want 1", drained)
	}
	if tr[pgstore.CauseSharedNonce] != 1 {
		t.Fatalf("transitions = %v, want a shared-nonce break (B recovers owner-free from A)", tr)
	}
	status, priv := keyStatusPriv(t, b.Pubkey)
	if status != 2 {
		t.Fatalf("key B status = %d, want 2 (BROKEN)", status)
	}
	if !bytes.Equal(priv, b.Priv) {
		t.Fatalf("recovered B priv = %x, want planted %x", priv, b.Priv)
	}
	if rows := pendingReuseRows(t); len(rows) != 0 {
		t.Fatalf("pending_reuse has %d rows after drain, want 0 (a wedged queue never drains)", len(rows))
	}
}
