package pace

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/redis/go-redis/v9"
	"github.com/testcontainers/testcontainers-go"
	tcredis "github.com/testcontainers/testcontainers-go/modules/redis"
)

const redisImage = "redis:7-alpine"

func startRedis(t *testing.T) string {
	t.Helper()
	ctx := context.Background()
	ctr, err := tcredis.Run(ctx, redisImage)
	if err != nil {
		t.Fatalf("start redis container: %v", err)
	}
	t.Cleanup(func() {
		if err := testcontainers.TerminateContainer(ctr); err != nil {
			t.Logf("terminate redis container: %v", err)
		}
	})
	url, err := ctr.ConnectionString(ctx)
	if err != nil {
		t.Fatalf("redis connection string: %v", err)
	}
	return url
}

func seed(t *testing.T, url, rate, maxBurst string) {
	t.Helper()
	opt, err := redis.ParseURL(url)
	if err != nil {
		t.Fatalf("parse url: %v", err)
	}
	c := redis.NewClient(opt)
	defer c.Close()
	ctx := context.Background()
	if err := c.HSet(ctx, SharedPotKey, "rate", rate, "max_burst", maxBurst).Err(); err != nil {
		t.Fatalf("seed HSET: %v", err)
	}
}

func mustLease(t *testing.T, s *RedisStore, want uint64) Lease {
	t.Helper()
	l, err := s.Lease(want)
	if err != nil {
		t.Fatalf("lease(%d): %v", want, err)
	}
	return l
}

func wantFatal(t *testing.T, err error, ctx string) {
	t.Helper()
	var se *StoreError
	if !errors.As(err, &se) || !se.Fatal {
		t.Fatalf("%s: want fatal StoreError, got %v", ctx, err)
	}
}

func wantTransient(t *testing.T, err error, ctx string) {
	t.Helper()
	var se *StoreError
	if !errors.As(err, &se) || se.Fatal {
		t.Fatalf("%s: want transient StoreError, got %v", ctx, err)
	}
}

func TestRedisStore_MalformedURLIsFatal(t *testing.T) {
	for _, bad := range []string{"not-a-url", ""} {
		_, err := NewRedisStore(bad)
		wantFatal(t, err, "malformed URL "+bad)
	}
}

func TestRedisStore_UnseededPotIsTransient(t *testing.T) {
	store, err := NewRedisStore(startRedis(t))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	_, err = store.Lease(5)
	wantTransient(t, err, "unseeded pot")
}

func TestRedisStore_MisseedZeroRateIsFatal(t *testing.T) {
	url := startRedis(t)
	seed(t, url, "0", "100")
	store, err := NewRedisStore(url)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	_, err = store.Lease(5)
	wantFatal(t, err, "rate=0 mis-seed")
}

func TestRedisStore_MisseedNonNumericRateIsFatal(t *testing.T) {
	url := startRedis(t)
	seed(t, url, "not-a-number", "100")
	store, err := NewRedisStore(url)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	_, err = store.Lease(5)
	wantFatal(t, err, "non-numeric rate mis-seed")
}

func TestRedisStore_BucketStartsEmptyAndRefillsByElapsed(t *testing.T) {
	url := startRedis(t)
	seed(t, url, "100", "100")
	store, err := NewRedisStore(url)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	l0 := mustLease(t, store, 1000)
	if l0.Granted > 2 {
		t.Fatalf("empty-init first lease grants ~0, got %d", l0.Granted)
	}
	if l0.Rate != 100.0 {
		t.Fatalf("rate must surface from the bucket, got %v", l0.Rate)
	}
	time.Sleep(400 * time.Millisecond)
	l1 := mustLease(t, store, 1000)
	if l1.Granted < 20 || l1.Granted > 100 {
		t.Fatalf("refill-by-elapsed within burst, got %d", l1.Granted)
	}
}

func TestRedisStore_MaxBurstCapsBankedCredit(t *testing.T) {
	url := startRedis(t)
	seed(t, url, "100", "30")
	store, err := NewRedisStore(url)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	_ = mustLease(t, store, 1)
	time.Sleep(700 * time.Millisecond)
	l := mustLease(t, store, 1000)
	if l.Granted > 30 {
		t.Fatalf("burst caps banked credit at 30, got %d", l.Granted)
	}
	if l.Granted < 20 {
		t.Fatalf("should sit near the 30 cap, got %d", l.Granted)
	}
}

func TestRedisStore_TwoClientsShareOneBucketAtomically(t *testing.T) {
	url := startRedis(t)
	seed(t, url, "1000", "50")
	a, err := NewRedisStore(url)
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close()
	b, err := NewRedisStore(url)
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()
	_ = mustLease(t, a, 1)
	time.Sleep(300 * time.Millisecond)
	ga := mustLease(t, a, 1000).Granted
	gb := mustLease(t, b, 1000).Granted
	if ga+gb > 55 {
		t.Fatalf("two clients share ONE bucket: %d+%d exceeds burst+refill", ga, gb)
	}
	if ga < 40 {
		t.Fatalf("A should drain most of the 50-token bucket, got %d", ga)
	}
}

func TestSharedPacer_ChargesAgainstARealPot(t *testing.T) {
	url := startRedis(t)
	seed(t, url, "1000", "1000")
	store, err := NewRedisStore(url)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	pacer := NewSharedPacer(store, NewRealTimer(), FailClosed, NoopSink{})
	for i := 0; i < 5; i++ {
		if err := pacer.Charge(10); err != nil {
			t.Fatalf("charge: %v", err)
		}
	}
	if pacer.IsDegraded() {
		t.Fatal("must not be degraded against a healthy pot")
	}
}
