package pgstore_test

import (
	"context"
	"os"
	"runtime"
	"runtime/pprof"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"bn/internal/pgstore"
	"bn/internal/testsig"
	v1 "bn/schemas/gen/go/biased_nonces/v1"
)

func TestIngestProfile(t *testing.T) {
	if os.Getenv("BN_INGEST_PROFILE") == "" {
		t.Skip("set BN_INGEST_PROFILE=1 to run the ingest load+profile harness")
	}
	n := envInt(t, "BN_PROFILE_N", 50000)
	conc := envInt(t, "BN_PROFILE_CONC", 64)
	fast := os.Getenv("BN_PROFILE_FAST") != ""
	if n <= 0 || conc <= 0 {
		t.Fatalf("BN_PROFILE_N and BN_PROFILE_CONC must be positive (got n=%d conc=%d)", n, conc)
	}

	reset(t)
	store := newBareStore()
	if fast {
		store.UseOneShotIngest(true)
	}
	ctx := context.Background()

	type bundle struct{ pubkey, r, s, h []byte }
	bundles := make([]bundle, n)
	for i := 0; i < n; i++ {
		d := int64(i + 1)
		k := int64(1)<<40 + int64(i+1)
		kd := testsig.ECDSANonceKey(t, d, k, int64(i+1))
		bundles[i] = bundle{kd.Pubkey, kd.Sig.R, kd.Sig.S, kd.Sig.MsgHash}
	}

	runtime.SetMutexProfileFraction(1)
	runtime.SetBlockProfileRate(1)
	defer runtime.SetMutexProfileFraction(0)
	defer runtime.SetBlockProfileRate(0)

	if p := os.Getenv("BN_PROFILE_CPU"); p != "" {
		f, err := os.Create(p)
		if err != nil {
			t.Fatalf("create cpu profile: %v", err)
		}
		defer f.Close()
		if err := pprof.StartCPUProfile(f); err != nil {
			t.Fatalf("start cpu profile: %v", err)
		}
		defer pprof.StopCPUProfile()
	}

	var idx int64 = -1
	var seq int64
	var errCount int64
	var wg sync.WaitGroup
	start := time.Now()
	for w := 0; w < conc; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				i := atomic.AddInt64(&idx, 1)
				if i >= int64(n) {
					return
				}
				b := bundles[i]
				keyID, inserted, err := store.GetOrCreateKeyIDInserted(ctx, b.pubkey,
					v1.Curve_CURVE_SECP256K1, v1.Algo_ALGO_ECDSA)
				if err != nil {
					atomic.AddInt64(&errCount, 1)
					continue
				}
				u := pgstore.IngestUpdate{
					Pubkey: b.pubkey,
					KeyID:  keyID,
					Source: testSource,
					Curve:  v1.Curve_CURVE_SECP256K1,
					Algo:   v1.Algo_ALGO_ECDSA,
					Sigs: []pgstore.SigInsert{{
						R: b.r, S: b.s, MsgHash: b.h,
						IngestSeq: atomic.AddInt64(&seq, 1),
					}},
				}
				if fast {
					_, _, _, err = store.ApplyIngestFast(ctx, u, inserted)
				} else {
					_, err = store.ApplyIngest(ctx, u)
				}
				if err != nil {
					atomic.AddInt64(&errCount, 1)
				}
			}
		}()
	}
	wg.Wait()
	elapsed := time.Since(start)

	writeLookupProfile(t, "BN_PROFILE_MUTEX", "mutex")
	writeLookupProfile(t, "BN_PROFILE_BLOCK", "block")

	mode := "baseline(ApplyIngest)"
	if fast {
		mode = "fast(ApplyIngestFast one-shot CTE)"
	}
	t.Logf("ingest profile: mode=%s n=%d conc=%d elapsed=%s throughput=%.0f bundles/s per-bundle=%.1fµs errors=%d",
		mode, n, conc, elapsed.Round(time.Millisecond),
		float64(n)/elapsed.Seconds(),
		float64(elapsed.Microseconds())/float64(n)*float64(conc), errCount)
	if errCount > 0 {
		t.Fatalf("%d ingest errors during profile run", errCount)
	}
}

func envInt(t *testing.T, name string, def int) int {
	t.Helper()
	v := os.Getenv(name)
	if v == "" {
		return def
	}
	n, err := strconv.Atoi(v)
	if err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	return n
}

func writeLookupProfile(t *testing.T, envVar, name string) {
	t.Helper()
	p := os.Getenv(envVar)
	if p == "" {
		return
	}
	f, err := os.Create(p)
	if err != nil {
		t.Fatalf("create %s profile: %v", name, err)
	}
	defer f.Close()
	if err := pprof.Lookup(name).WriteTo(f, 0); err != nil {
		t.Fatalf("write %s profile: %v", name, err)
	}
}
