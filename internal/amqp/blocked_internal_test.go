package amqp

import (
	"context"
	"errors"
	"testing"
	"time"

	amqp091 "github.com/rabbitmq/amqp091-go"
)

func TestPublishDeferredFailsFastWhenBlocked(t *testing.T) {
	c := &Conn{closed: make(chan struct{}), fatalDone: make(chan struct{})}
	c.blocked.Store(true)
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if _, err := c.PublishDeferred(ctx, "q", []byte("x")); !errors.Is(err, ErrBlocked) {
		t.Fatalf("PublishDeferred while blocked = %v; want ErrBlocked", err)
	}
	if err := c.Publish(ctx, "q", []byte("x")); !errors.Is(err, ErrBlocked) {
		t.Fatalf("Publish while blocked = %v; want ErrBlocked", err)
	}
}

func TestConsumeBlockingTracksBlockingEvents(t *testing.T) {
	c := &Conn{closed: make(chan struct{})}
	c.blkGen = 7
	blk := make(chan amqp091.Blocking)
	c.wg.Add(1)
	done := make(chan struct{})
	go func() { c.consumeBlocking(blk, 7); close(done) }()

	blk <- amqp091.Blocking{Active: true, Reason: "memory resource limit"}
	waitBool(t, func() bool { return c.blocked.Load() }, "blocked after connection.blocked")

	blk <- amqp091.Blocking{Active: false}
	waitBool(t, func() bool { return !c.blocked.Load() }, "unblocked after connection.unblocked")

	close(blk)
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("consumeBlocking did not exit when the notify channel closed")
	}
}

func TestConsumeBlockingIgnoresSupersededGeneration(t *testing.T) {
	c := &Conn{closed: make(chan struct{})}
	c.blkGen = 8
	blk := make(chan amqp091.Blocking)
	c.wg.Add(1)
	done := make(chan struct{})
	go func() { c.consumeBlocking(blk, 7); close(done) }()

	blk <- amqp091.Blocking{Active: true}
	time.Sleep(20 * time.Millisecond)
	if c.blocked.Load() {
		t.Fatal("a superseded-generation watcher must not write the blocked gate")
	}

	close(blk)
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("consumeBlocking did not exit when the notify channel closed")
	}
}

func waitBool(t *testing.T, cond func() bool, what string) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(2 * time.Millisecond)
	}
	t.Fatalf("condition never held: %s", what)
}
