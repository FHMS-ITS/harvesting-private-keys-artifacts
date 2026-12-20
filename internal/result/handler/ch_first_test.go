package handler_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/ClickHouse/clickhouse-go/v2"
	"github.com/jackc/pgx/v5/pgconn"

	"bn/internal/result/handler"
	v1 "bn/schemas/gen/go/biased_nonces/v1"
)

func TestSettleRoutesAllOutcomesToCH(t *testing.T) {
	store := &fakeStore{}
	ch := &fakeCH{}
	h := handler.New(store, ch, unitLogger(), nil, 2, time.Hour)
	in := make(chan handler.Delivery, 2)
	in <- goodDelivery(t, v1.Outcome_OUTCOME_SUCCESS)
	in <- goodDelivery(t, v1.Outcome_OUTCOME_FAILURE)
	cancel, wait := runLoop(t, h, in)
	defer wait()
	defer cancel()

	waitUntil(t, "batch settled", func() bool { return len(store.calls()) == 1 })
	if got := store.calls()[0]; len(got) != 2 {
		t.Fatalf("PG batch size = %d, want 2", len(got))
	}
	rows := ch.recorded()
	if len(rows) != 2 {
		t.Fatalf("CH rows = %d, want 2 (SUCCESS + FAILURE both settle to the ledger)", len(rows))
	}
	seen := map[int16]bool{}
	for _, r := range rows {
		seen[r.Outcome] = true
	}
	if !seen[1] || !seen[2] {
		t.Errorf("CH outcomes = %v, want both SUCCESS(1) and FAILURE(2)", seen)
	}
}

func TestSettleRetriesTransientCHError(t *testing.T) {
	store := &fakeStore{}
	ch := &fakeCH{failUntil: 1, failErr: &clickhouse.Exception{Code: 252, Message: "too many parts"}}
	h := handler.New(store, ch, unitLogger(), nil, 1, time.Hour)
	d := goodDelivery(t, v1.Outcome_OUTCOME_FAILURE)
	in := make(chan handler.Delivery, 1)
	in <- d
	cancel, wait := runLoop(t, h, in)
	defer wait()
	defer cancel()

	waitUntil(t, "delivery acked after CH retry", func() bool { a, _, _ := d.disposition(); return a == 1 })
	if ch.count() < 2 {
		t.Errorf("CH insert attempts = %d, want >= 2 (retried after the transient error)", ch.count())
	}
	if len(store.calls()) != 1 {
		t.Errorf("PG settlements = %d, want 1 (proceeds after CH clears)", len(store.calls()))
	}
}

func TestSettleFailsLoudOnStructuralCHError(t *testing.T) {
	store := &fakeStore{}
	ch := &fakeCH{failUntil: 100, failErr: errors.New("type mismatch: not a transient exception")}
	h := handler.New(store, ch, unitLogger(), nil, 1, time.Hour)
	d := goodDelivery(t, v1.Outcome_OUTCOME_FAILURE)
	in := make(chan handler.Delivery, 1)
	in <- d

	errc := make(chan error, 1)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { errc <- h.Run(ctx, in) }()

	select {
	case err := <-errc:
		if err == nil {
			t.Fatal("Run returned nil, want a fatal error on a structural CH failure")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("Run did not exit on a structural CH failure (did it retry-spin?)")
	}
	if _, rq, _ := d.disposition(); rq != 1 {
		t.Errorf("delivery requeue count = %d, want 1 (unacked, redelivers)", rq)
	}
	if len(store.calls()) != 0 {
		t.Errorf("PG settlements = %d, want 0 (PG never reached on a CH failure)", len(store.calls()))
	}
}

func TestSettleFailsLoudOnStructuralPGError(t *testing.T) {
	store := &fakeStore{err: &pgconn.PgError{Code: "23514", Message: "check constraint violated"}}
	h := handler.New(store, &fakeCH{}, unitLogger(), nil, 1, time.Hour)
	d := goodDelivery(t, v1.Outcome_OUTCOME_FAILURE)
	in := make(chan handler.Delivery, 1)
	in <- d

	errc := make(chan error, 1)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { errc <- h.Run(ctx, in) }()

	select {
	case err := <-errc:
		if err == nil {
			t.Fatal("Run returned nil, want a fatal error on a structural PG failure")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("Run did not exit on a structural PG failure (did it retry-spin?)")
	}
	if _, rq, _ := d.disposition(); rq != 1 {
		t.Errorf("delivery requeue count = %d, want 1 (unacked, redelivers)", rq)
	}
}

func TestSettleRequeuesTransientPGError(t *testing.T) {
	store := &fakeStore{err: &pgconn.PgError{Code: "40P01", Message: "deadlock detected"}}
	h := handler.New(store, &fakeCH{}, unitLogger(), nil, 1, time.Hour)
	d := goodDelivery(t, v1.Outcome_OUTCOME_FAILURE)
	in := make(chan handler.Delivery, 1)
	in <- d
	cancel, wait := runLoop(t, h, in)
	defer wait()
	defer cancel()

	waitUntil(t, "delivery requeued on transient PG error", func() bool { _, rq, _ := d.disposition(); return rq >= 1 })
	if a, _, _ := d.disposition(); a != 0 {
		t.Errorf("delivery acked (%d) on a transient PG error, want requeue only", a)
	}
}
