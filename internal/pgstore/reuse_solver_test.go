package pgstore_test

import (
	"bytes"
	"context"
	"io"
	"log/slog"
	"testing"

	"bn/internal/pgstore"
	"bn/internal/reuse"
	"bn/internal/testsig"
	v1 "bn/schemas/gen/go/biased_nonces/v1"
)

func TestReuseSolverStoreSurface(t *testing.T) {
	resetSigsAndKeys(t)
	s := newBareStore()
	ctx := context.Background()
	log := slog.New(slog.NewTextHandler(io.Discard, nil))

	const d1, d2 = 0x11, 0x22
	const k1, k2 = 0x3333, 0x4444
	a := testsig.ECDSANonceKey(t, d1, k1, 201)
	b := testsig.ECDSANonceKey(t, d2, k1, 202)
	c := testsig.ECDSANonceKey(t, d2, k2, 203)
	e := testsig.ECDSANonceKey(t, d1, k2, 204)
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

	if _, _, complete, err := s.WalkReuseComponentReadOnly(ctx, int16(secp), a.Sig.R); err != nil {
		t.Fatalf("walk (pending): %v", err)
	} else if complete {
		t.Fatal("Gate 2a: walk returned complete while a component point is still pending — must defer")
	}

	capped := reuse.NewComponentSolver(2, reuse.InlineSeedBudget, log)
	if _, _, err := reuse.DrainPending(ctx, s, capped, pgstore.NewReuseSolveMemo()); err != nil {
		t.Fatalf("capped drain: %v", err)
	}
	if st, _ := keyStatusPriv(t, pub1); st == 2 {
		t.Fatal("K1 recovered by the capped drain — the fixture must be drained-but-unrecovered")
	}
	if rows := pendingReuseRows(t); len(rows) != 0 {
		t.Fatalf("pending_reuse = %d rows after drain, want 0 (fully drained)", len(rows))
	}

	points, err := s.PendingReuseSolverComponents(ctx)
	if err != nil {
		t.Fatalf("PendingReuseSolverComponents: %v", err)
	}
	if len(points) == 0 {
		t.Fatal("work query found no components, want the unrecovered cross-key core")
	}

	members, root, complete, err := s.WalkReuseComponentReadOnly(ctx, points[0].Curve, points[0].R)
	if err != nil {
		t.Fatalf("walk (drained): %v", err)
	}
	if !complete {
		t.Fatal("walk not complete after drain — every point should be out of pending_reuse")
	}
	if len(members) != 4 || len(root) == 0 {
		t.Fatalf("walk materialised %d members / root len %d, want 4 / non-empty", len(members), len(root))
	}

	solve := reuse.NewComponentSolver(1<<20, reuse.InlineSeedBudget, log)
	findings, recoveries, _, err := solve(members)
	if err != nil {
		t.Fatalf("solve: %v", err)
	}
	if _, err := s.ApplyReuseRecoveries(ctx, findings, recoveries); err != nil {
		t.Fatalf("ApplyReuseRecoveries: %v", err)
	}
	for _, want := range []struct {
		pubkey, priv []byte
		label        string
	}{{pub1, a.Priv, "K1"}, {pub2, b.Priv, "K2"}} {
		st, priv := keyStatusPriv(t, want.pubkey)
		if st != 2 || !bytes.Equal(priv, want.priv) {
			t.Fatalf("%s status=%d priv=%x, want BROKEN with %x", want.label, st, priv, want.priv)
		}
	}
	if rows := pendingReuseRows(t); len(rows) != 0 {
		t.Fatalf("pending_reuse = %d rows after solver apply, want 0 (reEnqueue=false)", len(rows))
	}
}
