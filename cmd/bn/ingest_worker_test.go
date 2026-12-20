package main

import (
	"context"
	"io"
	"log/slog"
	"strings"
	"testing"

	"github.com/spf13/cobra"

	"bn/internal/pgstore"
)

func discardLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}

func TestApplyAttackParamsSourceOff(t *testing.T) {
	t.Setenv("BN_ATTACK_PARAMS_SOURCE", "")
	if err := applyAttackParamsSource(
		context.Background(), pgstore.New(nil), discardLogger(), "off", "",
	); err != nil {
		t.Fatalf("off mode: unexpected error %v", err)
	}
}

func TestApplyAttackParamsSourceErrorsNameOff(t *testing.T) {
	t.Run("unset", func(t *testing.T) {
		t.Setenv("BN_ATTACK_PARAMS_SOURCE", "")
		err := applyAttackParamsSource(context.Background(), pgstore.New(nil), discardLogger(), "", "")
		if err == nil || !strings.Contains(err.Error(), "off") {
			t.Fatalf("unset source error = %v; want one naming 'off'", err)
		}
	})
	t.Run("unknown", func(t *testing.T) {
		err := applyAttackParamsSource(context.Background(), pgstore.New(nil), discardLogger(), "garbage", "")
		if err == nil || !strings.Contains(err.Error(), "off") {
			t.Fatalf("unknown source error = %v; want one naming 'off'", err)
		}
	})
}

func concurrencyCmd() (*cobra.Command, *int) {
	cmd := &cobra.Command{Use: "x"}
	var v int
	cmd.Flags().IntVar(&v, "ingest-concurrency", defaultIngestConcurrency, "")
	return cmd, &v
}

func TestResolveIngestConcurrency(t *testing.T) {
	t.Run("default when neither flag nor env set", func(t *testing.T) {
		cmd, v := concurrencyCmd()
		got, err := resolveIngestConcurrency(cmd, *v)
		if err != nil || got != defaultIngestConcurrency {
			t.Fatalf("got %d, err %v; want %d, nil", got, err, defaultIngestConcurrency)
		}
	})

	t.Run("explicit flag wins over env", func(t *testing.T) {
		t.Setenv("BN_INGEST_CONCURRENCY", "7")
		cmd, v := concurrencyCmd()
		if err := cmd.Flags().Set("ingest-concurrency", "5"); err != nil {
			t.Fatalf("set flag: %v", err)
		}
		got, err := resolveIngestConcurrency(cmd, *v)
		if err != nil || got != 5 {
			t.Fatalf("got %d, err %v; want 5, nil (flag overrides env)", got, err)
		}
	})

	t.Run("env used when flag unset", func(t *testing.T) {
		t.Setenv("BN_INGEST_CONCURRENCY", "8")
		cmd, v := concurrencyCmd()
		got, err := resolveIngestConcurrency(cmd, *v)
		if err != nil || got != 8 {
			t.Fatalf("got %d, err %v; want 8, nil", got, err)
		}
	})

	t.Run("empty env fails loud", func(t *testing.T) {
		t.Setenv("BN_INGEST_CONCURRENCY", "")
		cmd, v := concurrencyCmd()
		if _, err := resolveIngestConcurrency(cmd, *v); err == nil {
			t.Fatal("empty BN_INGEST_CONCURRENCY accepted; want an error")
		}
	})

	t.Run("non-integer env fails loud", func(t *testing.T) {
		t.Setenv("BN_INGEST_CONCURRENCY", "lots")
		cmd, v := concurrencyCmd()
		if _, err := resolveIngestConcurrency(cmd, *v); err == nil {
			t.Fatal("non-integer BN_INGEST_CONCURRENCY accepted; want an error")
		}
	})

	t.Run("below one fails loud", func(t *testing.T) {
		t.Setenv("BN_INGEST_CONCURRENCY", "0")
		cmd, v := concurrencyCmd()
		if _, err := resolveIngestConcurrency(cmd, *v); err == nil {
			t.Fatal("concurrency 0 accepted; want an error")
		}
	})

	t.Run("above int32 fails loud", func(t *testing.T) {
		t.Setenv("BN_INGEST_CONCURRENCY", "4294967297")
		cmd, v := concurrencyCmd()
		if got, err := resolveIngestConcurrency(cmd, *v); err == nil {
			t.Fatalf("concurrency 4294967297 accepted as %d; want an error", got)
		}
	})
}

func TestRegistryRebuildWorkersFitThePool(t *testing.T) {
	for _, concurrency := range []int{1, 4, 32, 128} {
		got := rebuildWorkersFor(concurrency)
		if got > concurrency {
			t.Errorf("rebuild workers = %d at concurrency %d, want <= %d (pool is %d)",
				got, concurrency, concurrency, concurrency+7)
		}
		if got > registryRebuildWorkers {
			t.Errorf("rebuild workers = %d at concurrency %d, want <= the storage bound %d",
				got, concurrency, registryRebuildWorkers)
		}
		if got < 1 {
			t.Errorf("rebuild workers = %d at concurrency %d, want at least 1", got, concurrency)
		}
	}
}
