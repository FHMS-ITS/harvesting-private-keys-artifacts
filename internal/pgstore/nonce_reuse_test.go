package pgstore_test

import (
	"context"
	"testing"
)

func resetReuse(t *testing.T) {
	t.Helper()
	ctx := context.Background()
	for _, tbl := range []string{
		"bn.nonce_reuse_members", "bn.nonce_reuse", "bn.key_break_class",
		"bn.keys", "bn.signatures", "bn.pubkeys",
	} {
		if _, err := pool.Exec(ctx, "TRUNCATE "+tbl+" CASCADE"); err != nil {
			t.Fatalf("resetReuse %s: %v", tbl, err)
		}
	}
	if _, err := pool.Exec(ctx, "DELETE FROM bn.sources WHERE source NOT LIKE '@%'"); err != nil {
		t.Fatalf("resetReuse sources: %v", err)
	}
}

func markRecovered(t *testing.T, pubkey, priv []byte) {
	t.Helper()
	if _, err := pool.Exec(context.Background(),
		`UPDATE bn.keys SET status = 2, recovered_private_key = $2 WHERE pubkey = $1`,
		pubkey, priv); err != nil {
		t.Fatalf("markRecovered: %v", err)
	}
}

func countRows(t *testing.T, sql string, args ...any) int {
	t.Helper()
	var n int
	if err := pool.QueryRow(context.Background(), sql, args...).Scan(&n); err != nil {
		t.Fatalf("countRows: %v", err)
	}
	return n
}
