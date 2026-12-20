package dispatch_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"bn/internal/amqp"
	"bn/internal/dispatch"
	"bn/internal/schedqueue"
)

func TestShardPublisherReservesFirstShardWithRoom(t *testing.T) {
	const n = 3
	depth := map[string]int{
		schedqueue.ShardQueue(schedqueue.ScheduledBase, 0): 5000,
		schedqueue.ShardQueue(schedqueue.ScheduledBase, 1): 5000,
		schedqueue.ShardQueue(schedqueue.ScheduledBase, 2): 10,
	}
	gate, err := dispatch.NewCapGate(func(s string) (int, error) { return depth[s], nil }, 2000, time.Minute)
	if err != nil {
		t.Fatalf("NewCapGate: %v", err)
	}
	rr := schedqueue.NewRoundRobin(schedqueue.ScheduledBase, n, 0)
	var gotShard string
	var gotBodies [][]byte
	pub, err := dispatch.NewShardPublisher(rr.Next, n, gate,
		func(_ context.Context, shard string, bodies [][]byte) error {
			gotShard, gotBodies = shard, bodies
			return nil
		})
	if err != nil {
		t.Fatalf("NewShardPublisher: %v", err)
	}

	clear, err := pub.Reserve(context.Background())
	if err != nil || !clear {
		t.Fatalf("Reserve = %v,%v; want true,nil (shard 2 has room)", clear, err)
	}
	nacked, err := pub.Publish(context.Background(), [][]byte{[]byte("job")})
	if err != nil || nacked {
		t.Fatalf("Publish = %v,%v; want false,nil", nacked, err)
	}
	if want := schedqueue.ShardQueue(schedqueue.ScheduledBase, 2); gotShard != want {
		t.Fatalf("published to %q, want the shard with room %q", gotShard, want)
	}
	if len(gotBodies) != 1 {
		t.Fatalf("published %d bodies, want 1", len(gotBodies))
	}
}

func TestShardPublisherBackpressuresWhenAllShardsFull(t *testing.T) {
	const n = 4
	gate, err := dispatch.NewCapGate(func(string) (int, error) { return 9999, nil }, 2000, time.Minute)
	if err != nil {
		t.Fatalf("NewCapGate: %v", err)
	}
	rr := schedqueue.NewRoundRobin(schedqueue.ScheduledBase, n, 0)
	called := false
	pub, err := dispatch.NewShardPublisher(rr.Next, n, gate,
		func(context.Context, string, [][]byte) error { called = true; return nil })
	if err != nil {
		t.Fatalf("NewShardPublisher: %v", err)
	}
	clear, err := pub.Reserve(context.Background())
	if err != nil {
		t.Fatalf("Reserve err: %v", err)
	}
	if clear {
		t.Fatal("Reserve = clear; want backpressure when all shards are full")
	}
	if called {
		t.Fatal("publish func must not be called when Reserve backpressured")
	}
}

func TestShardPublisherPublishResults(t *testing.T) {
	const n = 2
	gate, err := dispatch.NewCapGate(func(string) (int, error) { return 0, nil }, 2000, time.Minute)
	if err != nil {
		t.Fatalf("NewCapGate: %v", err)
	}

	rr := schedqueue.NewRoundRobin(schedqueue.ScheduledBase, n, 0)
	pubNack, err := dispatch.NewShardPublisher(rr.Next, n, gate,
		func(context.Context, string, [][]byte) error { return amqp.ErrNacked })
	if err != nil {
		t.Fatalf("NewShardPublisher: %v", err)
	}
	if _, err := pubNack.Reserve(context.Background()); err != nil {
		t.Fatalf("Reserve: %v", err)
	}
	nacked, err := pubNack.Publish(context.Background(), [][]byte{{1}})
	if err != nil || !nacked {
		t.Fatalf("Publish on ErrNacked = %v,%v; want true,nil", nacked, err)
	}

	sentinel := errors.New("boom")
	rr2 := schedqueue.NewRoundRobin(schedqueue.ScheduledBase, n, 0)
	pubErr, err := dispatch.NewShardPublisher(rr2.Next, n, gate,
		func(context.Context, string, [][]byte) error { return sentinel })
	if err != nil {
		t.Fatalf("NewShardPublisher: %v", err)
	}
	if _, err := pubErr.Reserve(context.Background()); err != nil {
		t.Fatalf("Reserve: %v", err)
	}
	if _, err := pubErr.Publish(context.Background(), [][]byte{{1}}); !errors.Is(err, sentinel) {
		t.Fatalf("Publish on real error = %v; want wraps the sentinel", err)
	}

	rr3 := schedqueue.NewRoundRobin(schedqueue.ScheduledBase, n, 0)
	pubBare, err := dispatch.NewShardPublisher(rr3.Next, n, gate,
		func(context.Context, string, [][]byte) error { return nil })
	if err != nil {
		t.Fatalf("NewShardPublisher: %v", err)
	}
	if _, err := pubBare.Publish(context.Background(), [][]byte{{1}}); err == nil {
		t.Fatal("Publish without a prior Reserve must fail loud")
	}
}

func TestShardPublisherReservePropagatesProbeError(t *testing.T) {
	sentinel := errors.New("broker down")
	gate, err := dispatch.NewCapGate(func(string) (int, error) { return 0, sentinel }, 2000, time.Minute)
	if err != nil {
		t.Fatalf("NewCapGate: %v", err)
	}
	rr := schedqueue.NewRoundRobin(schedqueue.ScheduledBase, 2, 0)
	pub, err := dispatch.NewShardPublisher(rr.Next, 2, gate,
		func(context.Context, string, [][]byte) error { return nil })
	if err != nil {
		t.Fatalf("NewShardPublisher: %v", err)
	}
	if _, err := pub.Reserve(context.Background()); !errors.Is(err, sentinel) {
		t.Fatalf("Reserve probe error = %v; want wraps the sentinel", err)
	}
}

func TestNewShardPublisherValidates(t *testing.T) {
	gate, err := dispatch.NewCapGate(func(string) (int, error) { return 0, nil }, 2000, time.Minute)
	if err != nil {
		t.Fatalf("NewCapGate: %v", err)
	}
	next := func() string { return "q" }
	pubfn := func(context.Context, string, [][]byte) error { return nil }
	if _, err := dispatch.NewShardPublisher(nil, 2, gate, pubfn); err == nil {
		t.Fatal("nil nextShard must be a boundary error")
	}
	if _, err := dispatch.NewShardPublisher(next, 0, gate, pubfn); err == nil {
		t.Fatal("nShards < 1 must be a boundary error")
	}
	if _, err := dispatch.NewShardPublisher(next, 2, nil, pubfn); err == nil {
		t.Fatal("nil gate must be a boundary error")
	}
	if _, err := dispatch.NewShardPublisher(next, 2, gate, nil); err == nil {
		t.Fatal("nil publish must be a boundary error")
	}
}
