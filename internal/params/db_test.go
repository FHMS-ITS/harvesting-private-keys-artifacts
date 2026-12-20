package params

import (
	"context"
	"fmt"
	"os"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"

	"bn/internal/dbtest"
	"bn/internal/migrations/pg"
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

func isActive(t *testing.T, id uuid.UUID) bool {
	t.Helper()
	var a bool
	if err := pool.QueryRow(context.Background(),
		"SELECT active FROM bn.attack_params WHERE id=$1", id).Scan(&a); err != nil {
		t.Fatalf("read active %s: %v", id, err)
	}
	return a
}

type paramRow struct {
	curve, algo, biasType, biasPos int16
	biasSize, sigCount             int
	normalized, eliminateAlpha     bool
	active                         bool
	reduction                      string
	createdAt                      *time.Time
}

func (r paramRow) withDefaults() paramRow {
	if r.curve == 0 {
		r.curve = 1
	}
	if r.algo == 0 {
		r.algo = 1
	}
	if r.biasType == 0 {
		r.biasType = 1
	}
	if r.biasPos == 0 {
		r.biasPos = 1
	}
	if r.biasSize == 0 {
		r.biasSize = 64
	}
	if r.sigCount == 0 {
		r.sigCount = 4
	}
	if r.reduction == "" {
		r.reduction = "flatter"
	}
	return r
}

func insertParam(t *testing.T, in paramRow) uuid.UUID {
	t.Helper()
	id, err := tryInsertParam(in)
	if err != nil {
		t.Fatalf("insert param %+v: %v", in, err)
	}
	return id
}

func tryInsertParam(in paramRow) (uuid.UUID, error) {
	r := in.withDefaults()
	cols := "curve,algo,bias_type,bias_position,bias_size,signature_count,reduction,normalized,eliminate_alpha,active"
	vals := "$1,$2,$3,$4,$5,$6,$7,$8,$9,$10"
	args := []any{r.curve, r.algo, r.biasType, r.biasPos, r.biasSize, r.sigCount, r.reduction, r.normalized, r.eliminateAlpha, r.active}
	if r.createdAt != nil {
		cols += ",created_at"
		vals += ",$11"
		args = append(args, *r.createdAt)
	}
	var id uuid.UUID
	err := pool.QueryRow(context.Background(),
		"INSERT INTO bn.attack_params ("+cols+") VALUES ("+vals+") RETURNING id", args...).Scan(&id)
	return id, err
}
