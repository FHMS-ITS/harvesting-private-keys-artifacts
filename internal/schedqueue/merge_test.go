package schedqueue

import (
	"context"
	"testing"
	"time"
)

func TestMergeForwardsAllValues(t *testing.T) {
	a := make(chan int, 3)
	b := make(chan int, 3)
	for _, v := range []int{1, 2, 3} {
		a <- v
	}
	for _, v := range []int{4, 5, 6} {
		b <- v
	}
	close(a)
	close(b)

	out := Merge(context.Background(), []<-chan int{a, b})

	got := map[int]int{}
	done := make(chan struct{})
	go func() {
		defer close(done)
		for v := range out {
			got[v]++
		}
	}()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("merged output did not close after all sources closed")
	}

	for _, v := range []int{1, 2, 3, 4, 5, 6} {
		if got[v] != 1 {
			t.Errorf("value %d appeared %d times, want exactly 1", v, got[v])
		}
	}
	if len(got) != 6 {
		t.Errorf("got %d distinct values, want 6: %v", len(got), got)
	}
}

func TestMergeClosesOnContextCancel(t *testing.T) {
	a := make(chan int)
	b := make(chan int)
	ctx, cancel := context.WithCancel(context.Background())

	out := Merge(ctx, []<-chan int{a, b})
	cancel()

	select {
	case v, ok := <-out:
		if ok {
			t.Fatalf("received value %v from idle sources; want closed output", v)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("merged output did not close after ctx cancel with open sources")
	}
}

func TestMergeWakesForwarderBlockedOnSend(t *testing.T) {
	src := make(chan int, 1)
	src <- 42

	ctx, cancel := context.WithCancel(context.Background())
	out := Merge(ctx, []<-chan int{src})

	time.Sleep(100 * time.Millisecond)
	cancel()
	time.Sleep(100 * time.Millisecond)

	select {
	case v, ok := <-out:
		if ok {
			t.Fatalf("got value %d; the send parked before cancel should have been abandoned", v)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("out did not close after cancel — a forwarder parked on the send was not woken")
	}
}

func TestMergePreservesPerSourceOrder(t *testing.T) {
	src := make(chan int)
	out := Merge(context.Background(), []<-chan int{src})
	go func() {
		for i := 0; i < 100; i++ {
			src <- i
		}
		close(src)
	}()

	prev := -1
	n := 0
	for v := range out {
		if v <= prev {
			t.Fatalf("out of order: got %d after %d", v, prev)
		}
		prev = v
		n++
	}
	if n != 100 || prev != 99 {
		t.Fatalf("received %d values ending at %d; want 100 ending at 99", n, prev)
	}
}
