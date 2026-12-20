package seed_test

import (
	"context"
	"fmt"
	"os"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5/pgxpool"

	"bn/internal/dbtest"
	"bn/internal/migrations/pg"
	"bn/internal/seed"
)

var pool *pgxpool.Pool

func TestMain(m *testing.M) {
	ctx := context.Background()
	url, terminate, err := dbtest.StartPostgres(ctx)
	if err != nil {
		fmt.Fprintln(os.Stderr, "dbtest:", err)
		os.Exit(1)
	}
	code := run(ctx, url, m)
	if err := terminate(ctx); err != nil {
		fmt.Fprintln(os.Stderr, "terminate:", err)
	}
	os.Exit(code)
}

func run(ctx context.Context, url string, m *testing.M) int {
	if err := pg.Up(ctx, url); err != nil {
		fmt.Fprintln(os.Stderr, "migrate up:", err)
		return 1
	}
	p, err := pgxpool.New(ctx, url)
	if err != nil {
		fmt.Fprintln(os.Stderr, "open pool:", err)
		return 1
	}
	defer p.Close()
	pool = p
	return m.Run()
}

func truncate(t *testing.T) {
	t.Helper()
	if _, err := pool.Exec(context.Background(), "TRUNCATE bn.attack_params"); err != nil {
		t.Fatalf("truncate: %v", err)
	}
}

const oneCell = `{"curve":"SECP256K1","algo":"ECDSA","bias_type":"zero","bias_position":"prefix","signature_count":4,"bias_size":132,"reduction":"flatter","reduction_params":{"rhf":1.027},"eliminate_alpha":true,"normalized":false}`

func TestSeedInsertsActiveRow(t *testing.T) {
	truncate(t)
	ctx := context.Background()

	res, err := seed.LoadAttackParams(ctx, pool, []byte(oneCell), true)
	if err != nil {
		t.Fatalf("LoadAttackParams: %v", err)
	}
	if res.Inserted != 1 || res.Updated != 0 || res.Unchanged != 0 {
		t.Fatalf("result = %+v, want {Inserted:1}", res)
	}

	var (
		curve, algo, biasType, biasPos int16
		normalized                     bool
		biasSize, sigCount             int
		reduction                      string
		eliminateAlpha                 bool
		active                         bool
	)
	row := pool.QueryRow(ctx, `
		SELECT curve, algo, bias_type, bias_position, normalized, bias_size, signature_count,
		       reduction, eliminate_alpha, active
		FROM bn.attack_params`)
	if err := row.Scan(&curve, &algo, &biasType, &biasPos, &normalized, &biasSize, &sigCount,
		&reduction, &eliminateAlpha, &active); err != nil {
		t.Fatalf("scan: %v", err)
	}
	if curve != 1 || algo != 1 || biasType != 1 || biasPos != 1 {
		t.Errorf("enums = (curve %d, algo %d, bias_type %d, bias_position %d), want (1,1,1,1)",
			curve, algo, biasType, biasPos)
	}
	if normalized {
		t.Errorf("normalized = %v, want false (raw)", normalized)
	}
	if biasSize != 132 || sigCount != 4 || reduction != "flatter" {
		t.Errorf("got bias_size=%d sig_count=%d reduction=%q", biasSize, sigCount, reduction)
	}
	if !eliminateAlpha || !active {
		t.Errorf("flags eliminate_alpha=%v active=%v, want all true",
			eliminateAlpha, active)
	}
}

const zeroOffsetCell = `{"curve":"SECP256K1","algo":"ECDSA","bias_type":"zero","bias_position":"offset","bias_offset":64,"signature_count":8,"bias_size":128,"reduction":"flatter","reduction_params":{},"eliminate_alpha":false,"normalized":false}`

func TestSeedOffsetRowEncodesPosition(t *testing.T) {
	truncate(t)
	ctx := context.Background()

	res, err := seed.LoadAttackParams(ctx, pool, []byte(zeroOffsetCell), true)
	if err != nil {
		t.Fatalf("LoadAttackParams: %v", err)
	}
	if res.Inserted != 1 {
		t.Fatalf("result = %+v, want {Inserted:1}", res)
	}
	var biasPos int16
	if err := pool.QueryRow(ctx,
		`SELECT bias_position FROM bn.attack_params`).Scan(&biasPos); err != nil {
		t.Fatalf("scan: %v", err)
	}
	if biasPos != 1064 {
		t.Errorf("bias_position = %d, want 1064 (1000 + offset 64)", biasPos)
	}
}

func TestSeedOffsetRejections(t *testing.T) {
	truncate(t)
	ctx := context.Background()
	cases := []struct {
		name, json string
	}{
		{"missing bias_offset", `{"curve":"SECP256K1","algo":"ECDSA","bias_type":"zero","bias_position":"offset","signature_count":8,"bias_size":128,"reduction":"flatter","reduction_params":{},"eliminate_alpha":false,"normalized":false}`},
		{"offset out of range", `{"curve":"SECP256K1","algo":"ECDSA","bias_type":"zero","bias_position":"offset","bias_offset":200,"signature_count":8,"bias_size":128,"reduction":"flatter","reduction_params":{},"eliminate_alpha":false,"normalized":false}`},
		{"common-offset eliminate_alpha", `{"curve":"SECP256K1","algo":"ECDSA","bias_type":"common","bias_position":"offset","bias_offset":64,"signature_count":8,"bias_size":128,"reduction":"flatter","reduction_params":{},"eliminate_alpha":true,"normalized":false}`},
		{"zero-offset eliminate_alpha", `{"curve":"SECP256K1","algo":"ECDSA","bias_type":"zero","bias_position":"offset","bias_offset":64,"signature_count":8,"bias_size":128,"reduction":"flatter","reduction_params":{},"eliminate_alpha":true,"normalized":false}`},
		{"bias_offset on prefix", `{"curve":"SECP256K1","algo":"ECDSA","bias_type":"zero","bias_position":"prefix","bias_offset":64,"signature_count":4,"bias_size":132,"reduction":"flatter","reduction_params":{},"eliminate_alpha":true,"normalized":false}`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := seed.LoadAttackParams(ctx, pool, []byte(tc.json), true); err == nil {
				t.Fatalf("expected error for %q, got nil", tc.name)
			}
		})
	}
}

func TestSeedNormalizedRejections(t *testing.T) {
	truncate(t)
	ctx := context.Background()
	cases := []struct {
		name, json string
	}{
		{"common normalized", `{"curve":"SECP256K1","algo":"ECDSA","bias_type":"common","bias_position":"prefix","signature_count":5,"bias_size":96,"reduction":"flatter","reduction_params":{},"eliminate_alpha":true,"normalized":true}`},
		{"offset normalized", `{"curve":"SECP256K1","algo":"ECDSA","bias_type":"zero","bias_position":"offset","bias_offset":64,"signature_count":8,"bias_size":128,"reduction":"flatter","reduction_params":{},"eliminate_alpha":false,"normalized":true}`},
		{"missing normalized", `{"curve":"SECP256K1","algo":"ECDSA","bias_type":"zero","bias_position":"prefix","signature_count":4,"bias_size":132,"reduction":"flatter","reduction_params":{},"eliminate_alpha":true}`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := seed.LoadAttackParams(ctx, pool, []byte(tc.json), true); err == nil {
				t.Fatalf("expected error for %q, got nil", tc.name)
			}
		})
	}
}

const twoCellsRawAndNorm = `{"curve":"SECP256K1","algo":"ECDSA","bias_type":"zero","bias_position":"prefix","signature_count":4,"bias_size":132,"reduction":"flatter","reduction_params":{"rhf":1.027},"eliminate_alpha":true,"normalized":false}
{"curve":"SECP256K1","algo":"ECDSA","bias_type":"zero","bias_position":"prefix","signature_count":4,"bias_size":132,"reduction":"flatter","reduction_params":{"rhf":1.027},"eliminate_alpha":true,"normalized":true}`

func TestSeedDistinctNormalizationRows(t *testing.T) {
	truncate(t)
	ctx := context.Background()

	res, err := seed.LoadAttackParams(ctx, pool, []byte(twoCellsRawAndNorm), true)
	if err != nil {
		t.Fatalf("LoadAttackParams: %v", err)
	}
	if res.Inserted != 2 || res.Updated != 0 || res.Unchanged != 0 {
		t.Fatalf("result = %+v, want {Inserted:2}", res)
	}
	if total, active := countRows(t); total != 2 || active != 2 {
		t.Fatalf("rows total=%d active=%d, want 2/2", total, active)
	}

	for _, want := range []bool{false, true} {
		var got bool
		if err := pool.QueryRow(ctx,
			`SELECT normalized FROM bn.attack_params WHERE active AND normalized=$1`,
			want).Scan(&got); err != nil {
			t.Fatalf("scan normalized=%v: %v", want, err)
		}
		if got != want {
			t.Errorf("normalized=%v not found as an active row, got %v", want, got)
		}
	}
}

func countRows(t *testing.T) (total, active int) {
	t.Helper()
	ctx := context.Background()
	if err := pool.QueryRow(ctx, "SELECT count(*) FROM bn.attack_params").Scan(&total); err != nil {
		t.Fatalf("count total: %v", err)
	}
	if err := pool.QueryRow(ctx,
		"SELECT count(*) FROM bn.attack_params WHERE active").Scan(&active); err != nil {
		t.Fatalf("count active: %v", err)
	}
	return total, active
}

func TestSeedIdempotent(t *testing.T) {
	truncate(t)
	ctx := context.Background()

	if _, err := seed.LoadAttackParams(ctx, pool, []byte(oneCell), true); err != nil {
		t.Fatalf("first load: %v", err)
	}
	res, err := seed.LoadAttackParams(ctx, pool, []byte(oneCell), true)
	if err != nil {
		t.Fatalf("second load: %v", err)
	}
	if res.Inserted != 0 || res.Updated != 0 || res.Unchanged != 1 {
		t.Fatalf("second result = %+v, want {Unchanged:1}", res)
	}
	if total, active := countRows(t); total != 1 || active != 1 {
		t.Fatalf("rows total=%d active=%d, want 1/1", total, active)
	}
}

const oneCellBiggerBias = `{"curve":"SECP256K1","algo":"ECDSA","bias_type":"zero","bias_position":"prefix","signature_count":4,"bias_size":200,"reduction":"flatter","reduction_params":{"rhf":1.027},"eliminate_alpha":true,"normalized":false}`

func TestSeedUpdateViaImmutableRow(t *testing.T) {
	truncate(t)
	ctx := context.Background()

	if _, err := seed.LoadAttackParams(ctx, pool, []byte(oneCell), true); err != nil {
		t.Fatalf("first load: %v", err)
	}
	res, err := seed.LoadAttackParams(ctx, pool, []byte(oneCellBiggerBias), true)
	if err != nil {
		t.Fatalf("second load: %v", err)
	}
	if res.Inserted != 0 || res.Updated != 1 || res.Unchanged != 0 {
		t.Fatalf("result = %+v, want {Updated:1}", res)
	}

	if total, active := countRows(t); total != 2 || active != 1 {
		t.Fatalf("rows total=%d active=%d, want 2/1", total, active)
	}
	var activeBiasSize int
	if err := pool.QueryRow(ctx,
		"SELECT bias_size FROM bn.attack_params WHERE active").Scan(&activeBiasSize); err != nil {
		t.Fatalf("scan active bias_size: %v", err)
	}
	if activeBiasSize != 200 {
		t.Fatalf("active bias_size = %d, want 200", activeBiasSize)
	}
}

const plateauCurve = `{"curve":"SECP256K1","algo":"ECDSA","bias_type":"zero","bias_position":"prefix","signature_count":4,"bias_size":132,"reduction":"flatter","reduction_params":{"rhf":1.027},"eliminate_alpha":true,"normalized":false}
{"curve":"SECP256K1","algo":"ECDSA","bias_type":"zero","bias_position":"prefix","signature_count":4,"bias_size":120,"reduction":"flatter","reduction_params":{"rhf":1.027},"eliminate_alpha":true,"normalized":false}
{"curve":"SECP256K1","algo":"ECDSA","bias_type":"zero","bias_position":"prefix","signature_count":4,"bias_size":150,"reduction":"flatter","reduction_params":{"rhf":1.027},"eliminate_alpha":true,"normalized":false}`

func TestSeedCollapsesPlateauToMinBias(t *testing.T) {
	truncate(t)
	ctx := context.Background()

	res, err := seed.LoadAttackParams(ctx, pool, []byte(plateauCurve), true)
	if err != nil {
		t.Fatalf("LoadAttackParams: %v", err)
	}
	if res.Inserted != 1 || res.Updated != 0 || res.Unchanged != 0 {
		t.Fatalf("result = %+v, want {Inserted:1} (the plateau collapses to one row)", res)
	}
	if total, active := countRows(t); total != 1 || active != 1 {
		t.Fatalf("rows total=%d active=%d, want 1/1", total, active)
	}
	var biasSize int
	if err := pool.QueryRow(ctx,
		"SELECT bias_size FROM bn.attack_params WHERE active").Scan(&biasSize); err != nil {
		t.Fatalf("scan active bias_size: %v", err)
	}
	if biasSize != 120 {
		t.Fatalf("active bias_size = %d, want 120 (the minimum in the plateau)", biasSize)
	}
}

const denseGrid = `{"curve":"SECP256K1","algo":"ECDSA","bias_type":"zero","bias_position":"prefix","signature_count":50,"bias_size":9,"reduction":"flatter","reduction_params":{},"eliminate_alpha":true,"normalized":false}
{"curve":"SECP256K1","algo":"ECDSA","bias_type":"zero","bias_position":"prefix","signature_count":50,"bias_size":8,"reduction":"flatter","reduction_params":{},"eliminate_alpha":true,"normalized":false}
{"curve":"SECP256K1","algo":"ECDSA","bias_type":"zero","bias_position":"prefix","signature_count":51,"bias_size":10,"reduction":"flatter","reduction_params":{},"eliminate_alpha":true,"normalized":false}`

func TestSeedNoCollapseKeepsEveryGridRow(t *testing.T) {
	truncate(t)
	ctx := context.Background()

	res, err := seed.LoadAttackParams(ctx, pool, []byte(denseGrid), false)
	if err != nil {
		t.Fatalf("LoadAttackParams: %v", err)
	}
	if res.Inserted != 3 || res.Updated != 0 || res.Unchanged != 0 {
		t.Fatalf("first load = %+v, want {Inserted:3} (no row collapsed/flipped)", res)
	}
	if total, active := countRows(t); total != 3 || active != 3 {
		t.Fatalf("rows total=%d active=%d, want 3/3 (every grid row active)", total, active)
	}
	for _, bc := range [][2]int{{8, 50}, {9, 50}, {10, 51}} {
		var n int
		if err := pool.QueryRow(ctx,
			"SELECT count(*) FROM bn.attack_params WHERE active AND bias_size=$1 AND signature_count=$2",
			bc[0], bc[1]).Scan(&n); err != nil {
			t.Fatalf("count (bias %d, count %d): %v", bc[0], bc[1], err)
		}
		if n != 1 {
			t.Errorf("active rows for (bias %d, count %d) = %d, want 1", bc[0], bc[1], n)
		}
	}

	res, err = seed.LoadAttackParams(ctx, pool, []byte(denseGrid), false)
	if err != nil {
		t.Fatalf("reload: %v", err)
	}
	if res.Unchanged != 3 || res.Inserted != 0 || res.Updated != 0 {
		t.Fatalf("reload = %+v, want {Unchanged:3} (no-collapse load is idempotent)", res)
	}
}

func TestSeedCollapseReducesTheSameGrid(t *testing.T) {
	truncate(t)
	ctx := context.Background()

	res, err := seed.LoadAttackParams(ctx, pool, []byte(denseGrid), true)
	if err != nil {
		t.Fatalf("LoadAttackParams: %v", err)
	}
	if res.Inserted != 2 || res.Updated != 0 || res.Unchanged != 0 {
		t.Fatalf("result = %+v, want {Inserted:2} (count-50 plateau collapses)", res)
	}
	if total, active := countRows(t); total != 2 || active != 2 {
		t.Fatalf("rows total=%d active=%d, want 2/2", total, active)
	}
	var b50 int
	if err := pool.QueryRow(ctx,
		"SELECT bias_size FROM bn.attack_params WHERE active AND signature_count=50").Scan(&b50); err != nil {
		t.Fatalf("scan count-50 active bias: %v", err)
	}
	if b50 != 8 {
		t.Errorf("count-50 active bias = %d, want 8 (plateau min)", b50)
	}
}

func TestSeedRejectsSignatureCountOverCurveNbits(t *testing.T) {
	truncate(t)
	ctx := context.Background()

	cell := func(curve string, count int) string {
		return fmt.Sprintf(`{"curve":%q,"algo":"ECDSA","bias_type":"zero","bias_position":"prefix","signature_count":%d,"bias_size":132,"reduction":"flatter","reduction_params":{},"eliminate_alpha":true,"normalized":false}`, curve, count)
	}

	for _, tc := range []struct {
		name, curve string
		count       int
	}{
		{"secp256k1 over nbits", "SECP256K1", 257},
		{"secp521r1 over nbits", "SECP521R1", 522},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := seed.LoadAttackParams(ctx, pool, []byte(cell(tc.curve, tc.count)), true); err == nil {
				t.Fatalf("expected rejection for %s count=%d, got nil", tc.curve, tc.count)
			}
		})
	}

	for _, tc := range []struct {
		name, curve string
		count       int
	}{
		{"secp256k1 at nbits", "SECP256K1", 256},
		{"secp521r1 at nbits", "SECP521R1", 521},
		{"secp256k1 small", "SECP256K1", 4},
	} {
		t.Run(tc.name, func(t *testing.T) {
			truncate(t)
			if _, err := seed.LoadAttackParams(ctx, pool, []byte(cell(tc.curve, tc.count)), true); err != nil {
				t.Fatalf("expected %s count=%d to resolve, got %v", tc.curve, tc.count, err)
			}
		})
	}
}

func TestAttackParamsSignatureCountCheckBacksstop(t *testing.T) {
	truncate(t)
	ctx := context.Background()

	rawInsert := func(count int) error {
		_, err := pool.Exec(ctx, `
			INSERT INTO bn.attack_params
			    (curve, algo, bias_type, bias_position, bias_size, signature_count,
			     reduction, normalized, eliminate_alpha)
			VALUES (1, 1, 1, 1, 132, $1, 'flatter', false, true)`, count)
		return err
	}

	if err := rawInsert(1025); err == nil {
		t.Fatalf("expected CHECK to reject signature_count=1025, got nil")
	}
	truncate(t)
	if err := rawInsert(1024); err != nil {
		t.Fatalf("expected signature_count=1024 to insert (at the backstop), got %v", err)
	}
}

func TestSeedExampleFile(t *testing.T) {
	truncate(t)
	ctx := context.Background()

	data, err := os.ReadFile("testdata/attack_params.example.jsonl")
	if err != nil {
		t.Fatalf("read example file: %v", err)
	}

	want := 0
	for _, ln := range strings.Split(string(data), "\n") {
		if strings.TrimSpace(ln) != "" {
			want++
		}
	}
	if want < 16 {
		t.Fatalf("example has %d cells; too few to cover the taxonomy (16 real (algo,curve,bias_type) combinations alone)", want)
	}

	res, err := seed.LoadAttackParams(ctx, pool, data, true)
	if err != nil {
		t.Fatalf("load example: %v", err)
	}
	if res.Inserted != want || res.Updated != 0 || res.Unchanged != 0 {
		t.Fatalf("first load = %+v, want {Inserted:%d}", res, want)
	}

	res, err = seed.LoadAttackParams(ctx, pool, data, true)
	if err != nil {
		t.Fatalf("reload example: %v", err)
	}
	if res.Inserted != 0 || res.Updated != 0 || res.Unchanged != want {
		t.Fatalf("reload = %+v, want {Unchanged:%d}", res, want)
	}

	assertScalar := func(q string, want int, what string) {
		t.Helper()
		var got int
		if err := pool.QueryRow(ctx, q).Scan(&got); err != nil {
			t.Fatalf("%s: %v", what, err)
		}
		if got != want {
			t.Errorf("%s = %d, want %d", what, got, want)
		}
	}

	assertScalar(`SELECT count(DISTINCT curve) FROM bn.attack_params`, 7, "distinct curves")
	assertScalar(`SELECT count(DISTINCT algo) FROM bn.attack_params`, 2, "distinct algos")

	classes := []struct {
		name      string
		biasType  int
		posClause string
	}{
		{"zero/prefix", 1, "bias_position = 1"},
		{"zero/suffix", 1, "bias_position = 2"},
		{"zero/offset", 1, "bias_position > 1000"},
		{"common/prefix", 2, "bias_position = 1"},
		{"common/suffix", 2, "bias_position = 2"},
		{"common/offset", 2, "bias_position > 1000"},
	}
	for _, c := range classes {
		var n int
		if err := pool.QueryRow(ctx, fmt.Sprintf(
			`SELECT count(*) FROM bn.attack_params WHERE bias_type = %d AND %s`,
			c.biasType, c.posClause)).Scan(&n); err != nil {
			t.Fatalf("class %s: %v", c.name, err)
		}
		if n == 0 {
			t.Errorf("bias class %s: no rows, want >= 1", c.name)
		}
	}

	assertScalar(`SELECT count(DISTINCT normalized) FROM bn.attack_params`, 2, "distinct normalized")

	var minBias, maxBias, distinctBias int
	if err := pool.QueryRow(ctx,
		`SELECT min(bias_size), max(bias_size), count(DISTINCT bias_size) FROM bn.attack_params`).
		Scan(&minBias, &maxBias, &distinctBias); err != nil {
		t.Fatalf("bias_size spread: %v", err)
	}
	if minBias > 16 {
		t.Errorf("min bias_size = %d, want a near-floor cell (<= 16)", minBias)
	}
	if maxBias < 200 {
		t.Errorf("max bias_size = %d, want a large cell (>= 200)", maxBias)
	}
	if distinctBias < 10 {
		t.Errorf("distinct bias_size count = %d, want >= 10", distinctBias)
	}
}

func TestSeedVerifyEnvelopeFile(t *testing.T) {
	truncate(t)
	ctx := context.Background()

	data, err := os.ReadFile("testdata/attack_params.verify-envelope.jsonl")
	if err != nil {
		t.Fatalf("read verify-envelope file: %v", err)
	}

	want := 0
	for _, ln := range strings.Split(string(data), "\n") {
		if strings.TrimSpace(ln) != "" {
			want++
		}
	}
	if want != 88 {
		t.Fatalf("verify-envelope has %d cells, want 88 "+
			"(64 envelope + 4 secp256k1 offset + 16 EdDSA success + 4 EdDSA offset)", want)
	}

	res, err := seed.LoadAttackParams(ctx, pool, data, true)
	if err != nil {
		t.Fatalf("load verify-envelope: %v", err)
	}
	if res.Inserted != want || res.Updated != 0 || res.Unchanged != 0 {
		t.Fatalf("first load = %+v, want {Inserted:%d}", res, want)
	}
	res, err = seed.LoadAttackParams(ctx, pool, data, true)
	if err != nil {
		t.Fatalf("reload verify-envelope: %v", err)
	}
	if res.Inserted != 0 || res.Updated != 0 || res.Unchanged != want {
		t.Fatalf("reload = %+v, want {Unchanged:%d}", res, want)
	}

	assertScalar := func(q string, want int, what string) {
		t.Helper()
		var got int
		if err := pool.QueryRow(ctx, q).Scan(&got); err != nil {
			t.Fatalf("%s: %v", what, err)
		}
		if got != want {
			t.Errorf("%s = %d, want %d", what, got, want)
		}
	}

	assertScalar(`SELECT count(DISTINCT curve) FROM bn.attack_params`, 9, "distinct curves")
	assertScalar(`SELECT count(DISTINCT algo) FROM bn.attack_params`, 3, "distinct algos")
	assertScalar(`SELECT count(DISTINCT normalized) FROM bn.attack_params`, 1, "distinct normalized")
	assertScalar(`SELECT count(*) FROM bn.attack_params WHERE normalized`, 0, "normalized=true rows (envelope is raw-only)")
	assertScalar(`SELECT count(*) FROM bn.attack_params WHERE bias_position < 1000 AND bias_size < 229`, 0, "under-recoverable end cells (bias_size < 229)")
	assertScalar(`SELECT count(*) FROM bn.attack_params WHERE signature_count NOT IN (4, 8)`, 0, "rows outside signature_count {4,8}")

	assertScalar(`SELECT count(*) FROM bn.attack_params WHERE bias_position > 1000`, 8, "offset rows (4 secp256k1 + 4 EdDSA)")
	assertScalar(`SELECT count(*) FROM bn.attack_params
		WHERE bias_position = 1064 AND bias_size = 128 AND signature_count = 8
		  AND curve = 1 AND algo = 1 AND NOT eliminate_alpha`, 2, "ECDSA offset-64 EHNP rows (zero+common)")
	assertScalar(`SELECT count(*) FROM bn.attack_params
		WHERE bias_position = 1064 AND bias_size = 128 AND signature_count = 8
		  AND curve = 1 AND algo = 2 AND NOT eliminate_alpha`, 2, "Schnorr offset-64 EHNP rows (zero+common)")

	assertScalar(`SELECT count(*) FROM bn.attack_params WHERE algo = 3`, 20, "EdDSA rows (16 success + 4 offset)")
	assertScalar(`SELECT count(*) FROM bn.attack_params
		WHERE curve = 8 AND algo = 3 AND bias_position < 1000 AND bias_size = 229`, 8, "Ed25519 HNP success rows (bias_size 229)")
	assertScalar(`SELECT count(*) FROM bn.attack_params
		WHERE curve = 9 AND algo = 3 AND bias_position < 1000 AND bias_size = 422`, 8, "Ed448 HNP success rows (bias_size 422)")
	assertScalar(`SELECT count(*) FROM bn.attack_params
		WHERE curve = 8 AND algo = 3 AND bias_position = 1048 AND bias_size = 157 AND signature_count = 8 AND NOT eliminate_alpha`, 2, "Ed25519 offset-48 EHNP rows (zero+common)")
	assertScalar(`SELECT count(*) FROM bn.attack_params
		WHERE curve = 9 AND algo = 3 AND bias_position = 1048 AND bias_size = 350 AND signature_count = 8 AND NOT eliminate_alpha`, 2, "Ed448 offset-48 EHNP rows (zero+common)")

	for _, c := range []struct {
		name      string
		biasType  int
		posClause string
	}{
		{"zero/prefix", 1, "bias_position = 1"},
		{"zero/suffix", 1, "bias_position = 2"},
		{"common/prefix", 2, "bias_position = 1"},
		{"common/suffix", 2, "bias_position = 2"},
		{"zero/offset", 1, "bias_position > 1000"},
		{"common/offset", 2, "bias_position > 1000"},
	} {
		var n int
		if err := pool.QueryRow(ctx, fmt.Sprintf(
			`SELECT count(*) FROM bn.attack_params WHERE bias_type = %d AND %s`,
			c.biasType, c.posClause)).Scan(&n); err != nil {
			t.Fatalf("class %s: %v", c.name, err)
		}
		if n == 0 {
			t.Errorf("bias class %s: no rows, want >= 1", c.name)
		}
	}
}
