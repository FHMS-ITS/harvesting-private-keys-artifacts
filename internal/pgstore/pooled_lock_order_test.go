package pgstore_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgconn"

	"bn/internal/pgstore"
	v1 "bn/schemas/gen/go/biased_nonces/v1"
)

func isDeadlock(err error) bool {
	var pgErr *pgconn.PgError
	return errors.As(err, &pgErr) && pgErr.Code == "40P01"
}

func waitForLockWaiter(t *testing.T, ctx context.Context) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		var n int
		if err := pool.QueryRow(ctx,
			`SELECT count(*) FROM pg_stat_activity
			  WHERE wait_event_type = 'Lock' AND pid <> pg_backend_pid()`).Scan(&n); err != nil {
			t.Fatalf("poll pg_stat_activity: %v", err)
		}
		if n >= 1 {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatal("timed out waiting for the ingest tx to block on a lock (barrier never armed)")
}

func TestApplyIngestNoDeadlockAgainstPooledFirstWriter(t *testing.T) {
	resetSigsAndKeys(t)
	registerSource(t, "s1", false)
	registerSource(t, "s2", false)
	s := newBareStore()
	ctx := context.Background()

	pubkey := []byte("pooled-lock-order-key")
	keyID := keyIDOf(t, s, pubkey)
	sigs := realECDSASigs(t, 3)

	for i, src := range []string{"s1", "s2"} {
		if _, err := s.ApplyIngest(ctx, pgstore.IngestUpdate{
			Pubkey: pubkey, KeyID: keyID, Source: src, Normalized: false,
			Curve: v1.Curve_CURVE_SECP256K1, Algo: v1.Algo_ALGO_ECDSA, Sigs: sigs[i : i+1],
		}); err != nil {
			t.Fatalf("setup ApplyIngest %s: %v", src, err)
		}
	}
	var pooledRows int
	if err := pool.QueryRow(ctx,
		`SELECT count(*) FROM bn.keys WHERE pubkey=$1 AND source='@pooled'`, pubkey).Scan(&pooledRows); err != nil {
		t.Fatalf("check @pooled row: %v", err)
	}
	if pooledRows != 1 {
		t.Fatalf("@pooled rows = %d, want 1 (multi-source key precondition)", pooledRows)
	}

	conn, err := pool.Acquire(ctx)
	if err != nil {
		t.Fatalf("acquire T2 conn: %v", err)
	}
	defer conn.Release()
	t2, err := conn.Begin(ctx)
	if err != nil {
		t.Fatalf("begin T2: %v", err)
	}
	defer t2.Rollback(ctx)
	if _, err := t2.Exec(ctx,
		`SELECT 1 FROM bn.keys WHERE pubkey=$1 AND source='@pooled' FOR UPDATE`, pubkey); err != nil {
		t.Fatalf("T2 lock @pooled: %v", err)
	}

	t1done := make(chan error, 1)
	go func() {
		_, e := s.ApplyIngest(ctx, pgstore.IngestUpdate{
			Pubkey: pubkey, KeyID: keyID, Source: "s1", Normalized: false,
			Curve: v1.Curve_CURVE_SECP256K1, Algo: v1.Algo_ALGO_ECDSA, Sigs: sigs[2:3],
		})
		t1done <- e
	}()

	waitForLockWaiter(t, ctx)

	_, t2err := t2.Exec(ctx, `SELECT 1 FROM bn.keys WHERE pubkey=$1 AND source='s1' FOR UPDATE`, pubkey)
	if rbErr := t2.Rollback(ctx); rbErr != nil {
		t.Fatalf("rollback T2: %v", rbErr)
	}

	var t1err error
	select {
	case t1err = <-t1done:
	case <-time.After(10 * time.Second):
		t.Fatal("T1 ingest never completed after T2 released its locks")
	}

	if isDeadlock(t1err) || isDeadlock(t2err) {
		t.Fatalf("40P01 deadlock: ingest and a @pooled-first bn.keys writer locked (source,@pooled) in opposite order (t1err=%v, t2err=%v)", t1err, t2err)
	}
	if t1err != nil {
		t.Fatalf("T1 ingest errored (non-deadlock): %v", t1err)
	}
	if t2err != nil {
		t.Fatalf("T2 lock s1 errored (non-deadlock): %v", t2err)
	}
}
