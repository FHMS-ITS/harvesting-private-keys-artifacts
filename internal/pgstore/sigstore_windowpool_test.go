package pgstore_test

import (
	"bytes"
	"context"
	"fmt"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"

	"bn/internal/pgstore"
	"bn/internal/testsig"
	v1 "bn/schemas/gen/go/biased_nonces/v1"
)

const legacySlideWindowPoolPerSourceSQL = `
	WITH ordered AS (
	    SELECT r, s, msg_hash, ingest_seq, row_number() OVER (ORDER BY ingest_seq) AS ord
	    FROM bn.signatures WHERE key_id=$1 AND source=$2),
	bounds AS (
	    SELECT min(ord) AS lo, max(ord) AS hi FROM ordered WHERE ingest_seq = ANY($3::bigint[]))
	SELECT o.r, o.s, o.msg_hash, o.ingest_seq
	FROM ordered o, bounds b
	WHERE o.ord >= b.lo - ($4::int - 1) AND o.ord <= b.hi
	ORDER BY o.ord`

const legacySlideWindowPoolPooledSQL = `
	WITH ordered AS (
	    SELECT r, s, msg_hash, ingest_seq, row_number() OVER (ORDER BY ingest_seq) AS ord
	    FROM bn.signatures WHERE key_id=$1),
	bounds AS (
	    SELECT min(ord) AS lo, max(ord) AS hi FROM ordered WHERE ingest_seq = ANY($2::bigint[]))
	SELECT o.r, o.s, o.msg_hash, o.ingest_seq
	FROM ordered o, bounds b
	WHERE o.ord >= b.lo - ($3::int - 1) AND o.ord <= b.hi
	ORDER BY o.ord`

func legacySlideWindowPool(t *testing.T, keyID int64, source string, endSeqs []int64, n int) []pgstore.SeqSigRow {
	t.Helper()
	ctx := context.Background()
	var rows pgx.Rows
	var err error
	if source == "@pooled" {
		rows, err = pool.Query(ctx, legacySlideWindowPoolPooledSQL, keyID, endSeqs, n)
	} else {
		rows, err = pool.Query(ctx, legacySlideWindowPoolPerSourceSQL, keyID, source, endSeqs, n)
	}
	if err != nil {
		t.Fatalf("legacy slide window pool query: %v", err)
	}
	defer rows.Close()
	var out []pgstore.SeqSigRow
	for rows.Next() {
		var r pgstore.SeqSigRow
		if err := rows.Scan(&r.R, &r.S, &r.MsgHash, &r.IngestSeq); err != nil {
			t.Fatalf("scan legacy row: %v", err)
		}
		out = append(out, r)
	}
	if err := rows.Err(); err != nil {
		t.Fatalf("iterate legacy rows: %v", err)
	}
	return out
}

func assertPoolsIdentical(t *testing.T, label string, got, want []pgstore.SeqSigRow) {
	t.Helper()
	if len(got) != len(want) {
		t.Fatalf("%s: pool len = %d, want %d (new %v vs legacy %v)", label, len(got), len(want), seqs(got), seqs(want))
	}
	for i := range want {
		if got[i].IngestSeq != want[i].IngestSeq ||
			!bytes.Equal(got[i].R, want[i].R) ||
			!bytes.Equal(got[i].S, want[i].S) ||
			!bytes.Equal(got[i].MsgHash, want[i].MsgHash) {
			t.Fatalf("%s: row %d differs — new seq=%d r=%x, legacy seq=%d r=%x",
				label, i, got[i].IngestSeq, got[i].R, want[i].IngestSeq, want[i].R)
		}
	}
}

func seqs(rows []pgstore.SeqSigRow) []int64 {
	out := make([]int64, len(rows))
	for i, r := range rows {
		out[i] = r.IngestSeq
	}
	return out
}

func TestFetchSlideWindowPoolEquivalence(t *testing.T) {
	resetSigs(t)
	s := newBareStore()
	ctx := context.Background()
	keyID, err := s.GetOrCreateKeyID(ctx, []byte("pubkey-slidepool-equiv"), v1.Curve_CURVE_SECP256K1, v1.Algo_ALGO_ECDSA)
	if err != nil {
		t.Fatalf("GetOrCreateKeyID: %v", err)
	}
	seq := make([]int64, 10)
	for i := 0; i < 10; i++ {
		sig := testsig.ECDSA(t, 1)[0]
		seq[i] = int64((i + 1) * 10)
		seedSig(t, keyID, sig.R, sig.S, sig.MsgHash, "ethereum", seq[i])
	}
	ord := func(o int) int64 { return seq[o-1] }

	cases := []struct {
		name    string
		endSeqs []int64
		n       int
	}{
		{"single-mid-window", []int64{ord(6)}, 4},
		{"disjoint-windows", []int64{ord(4), ord(9)}, 3},
		{"adjacent-windows", []int64{ord(5), ord(6)}, 3},
		{"whole-key-n-equals-K", []int64{ord(10)}, 10},
		{"front-window-short-pool", []int64{ord(2)}, 4},
		{"single-sig-window-n1", []int64{ord(7)}, 1},
		{"multi-end-front-and-mid", []int64{ord(1), ord(8)}, 3},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := s.FetchSlideWindowPool(ctx, keyID, "ethereum", tc.endSeqs, tc.n)
			if err != nil {
				t.Fatalf("FetchSlideWindowPool: %v", err)
			}
			want := legacySlideWindowPool(t, keyID, "ethereum", tc.endSeqs, tc.n)
			assertPoolsIdentical(t, tc.name, got, want)
		})
	}
}

func TestFetchSlideWindowPoolPerSourceExcludesOtherSource(t *testing.T) {
	resetSigs(t)
	s := newBareStore()
	ctx := context.Background()
	keyID, err := s.GetOrCreateKeyID(ctx, []byte("pubkey-slidepool-persrc-exclude"), v1.Curve_CURVE_SECP256K1, v1.Algo_ALGO_ECDSA)
	if err != nil {
		t.Fatalf("GetOrCreateKeyID: %v", err)
	}
	for _, sq := range []int64{10, 30, 50, 70} {
		sig := testsig.ECDSA(t, 1)[0]
		seedSig(t, keyID, sig.R, sig.S, sig.MsgHash, "ethereum", sq)
	}
	for _, sq := range []int64{20, 40, 60} {
		sig := testsig.ECDSA(t, 1)[0]
		seedSig(t, keyID, sig.R, sig.S, sig.MsgHash, "gnosis", sq)
	}

	cases := []struct {
		name    string
		endSeqs []int64
		n       int
		want    []int64
	}{
		{"eth-tail-window", []int64{70}, 3, []int64{30, 50, 70}},
		{"eth-front-short", []int64{30}, 3, []int64{10, 30}},
		{"eth-whole", []int64{70}, 4, []int64{10, 30, 50, 70}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := s.FetchSlideWindowPool(ctx, keyID, "ethereum", tc.endSeqs, tc.n)
			if err != nil {
				t.Fatalf("FetchSlideWindowPool: %v", err)
			}
			assertPoolsIdentical(t, tc.name, got, legacySlideWindowPool(t, keyID, "ethereum", tc.endSeqs, tc.n))
			if gotSeqs := seqs(got); !equalInt64Slice(gotSeqs, tc.want) {
				t.Fatalf("%s: pool seqs = %v, want ethereum-only %v (gnosis rows must be excluded)", tc.name, gotSeqs, tc.want)
			}
		})
	}
}

func TestFetchSlideWindowPoolEquivalencePooled(t *testing.T) {
	resetSigs(t)
	s := newBareStore()
	ctx := context.Background()
	keyID, err := s.GetOrCreateKeyID(ctx, []byte("pubkey-slidepool-equiv-pooled"), v1.Curve_CURVE_SECP256K1, v1.Algo_ALGO_ECDSA)
	if err != nil {
		t.Fatalf("GetOrCreateKeyID: %v", err)
	}
	seq := make([]int64, 8)
	for i := 0; i < 8; i++ {
		sig := testsig.ECDSA(t, 1)[0]
		seq[i] = int64((i + 1) * 10)
		src := "ethereum"
		if i%2 == 1 {
			src = "gnosis"
		}
		seedSig(t, keyID, sig.R, sig.S, sig.MsgHash, src, seq[i])
	}
	ord := func(o int) int64 { return seq[o-1] }

	cases := []struct {
		name    string
		endSeqs []int64
		n       int
	}{
		{"pooled-merged-tail", []int64{ord(8)}, 3},
		{"pooled-disjoint", []int64{ord(3), ord(7)}, 2},
		{"pooled-front-short", []int64{ord(2)}, 4},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := s.FetchSlideWindowPool(ctx, keyID, "@pooled", tc.endSeqs, tc.n)
			if err != nil {
				t.Fatalf("FetchSlideWindowPool pooled: %v", err)
			}
			want := legacySlideWindowPool(t, keyID, "@pooled", tc.endSeqs, tc.n)
			assertPoolsIdentical(t, tc.name, got, want)
		})
	}
}

func TestFetchSlideWindowPoolPlanIsIndexRangeScan(t *testing.T) {
	resetSigs(t)
	s := newBareStore()
	ctx := context.Background()
	keyID, err := s.GetOrCreateKeyID(ctx, []byte("pubkey-slidepool-plan"), v1.Curve_CURVE_SECP256K1, v1.Algo_ALGO_ECDSA)
	if err != nil {
		t.Fatalf("GetOrCreateKeyID: %v", err)
	}
	var endSeq int64
	for i := 0; i < 12; i++ {
		sig := testsig.ECDSA(t, 1)[0]
		endSeq = int64((i + 1) * 10)
		seedSig(t, keyID, sig.R, sig.S, sig.MsgHash, "ethereum", endSeq)
	}
	if _, err := pool.Exec(ctx, "ANALYZE bn.signatures"); err != nil {
		t.Fatalf("analyze: %v", err)
	}

	tx, err := pool.Begin(ctx)
	if err != nil {
		t.Fatalf("begin: %v", err)
	}
	defer tx.Rollback(ctx)
	if _, err := tx.Exec(ctx, "SET LOCAL enable_seqscan = off"); err != nil {
		t.Fatalf("disable seqscan: %v", err)
	}
	plan := explain(t, ctx, tx, "EXPLAIN "+pgstore.SlideWindowPoolPerSourceSQL, keyID, "ethereum", []int64{endSeq}, 4)
	for _, bad := range []string{"WindowAgg", "CTE Scan", "Sort"} {
		if strings.Contains(plan, bad) {
			t.Fatalf("plan contains %q — expected index range scans only:\n%s", bad, plan)
		}
	}
	if !strings.Contains(plan, "Index") {
		t.Fatalf("plan is not index-served:\n%s", plan)
	}
}

func explain(t *testing.T, ctx context.Context, tx pgx.Tx, sql string, args ...any) string {
	t.Helper()
	rows, err := tx.Query(ctx, sql, args...)
	if err != nil {
		t.Fatalf("explain: %v", err)
	}
	defer rows.Close()
	var b strings.Builder
	for rows.Next() {
		var line string
		if err := rows.Scan(&line); err != nil {
			t.Fatalf("scan explain: %v", err)
		}
		fmt.Fprintln(&b, line)
	}
	if err := rows.Err(); err != nil {
		t.Fatalf("iterate explain: %v", err)
	}
	return b.String()
}

func TestEmbedWindowedJobFrontWindowFailsLoud(t *testing.T) {
	resetSigs(t)
	s := newBareStore()
	ctx := context.Background()
	keyID, err := s.GetOrCreateKeyID(ctx, []byte("pubkey-slidepool-frontfail"), v1.Curve_CURVE_SECP256K1, v1.Algo_ALGO_ECDSA)
	if err != nil {
		t.Fatalf("GetOrCreateKeyID: %v", err)
	}
	var seq2 int64
	for i := 0; i < 3; i++ {
		sig := testsig.ECDSA(t, 1)[0]
		sq := int64((i + 1) * 10)
		if i == 1 {
			seq2 = sq
		}
		seedSig(t, keyID, sig.R, sig.S, sig.MsgHash, "ethereum", sq)
	}
	pool, err := s.FetchSlideWindowPool(ctx, keyID, "ethereum", []int64{seq2}, 3)
	if err != nil {
		t.Fatalf("FetchSlideWindowPool: %v", err)
	}
	job := &v1.AttackJob{Params: []*v1.AttackParam{{SignatureCount: 3}}}
	if err := pgstore.EmbedWindowedJobFromPool(job, pool, []int64{seq2}, []uint32{0}, 3, keyID, "ethereum"); err == nil {
		t.Fatal("EmbedWindowedJobFromPool(front window that runs off the pool) = nil error; want fail-loud")
	}
}
