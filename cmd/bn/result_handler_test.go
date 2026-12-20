package main

import (
	"testing"
	"time"

	"github.com/spf13/cobra"
)

func batchSizeCmd() (*cobra.Command, *int) {
	cmd := &cobra.Command{Use: "x"}
	var v int
	cmd.Flags().IntVar(&v, "result-batch-size", defaultResultBatchSize, "")
	return cmd, &v
}

func batchTimeoutCmd() (*cobra.Command, *time.Duration) {
	cmd := &cobra.Command{Use: "x"}
	var v time.Duration
	cmd.Flags().DurationVar(&v, "result-batch-timeout", defaultResultBatchTimeout, "")
	return cmd, &v
}

func TestResolveResultBatchSize(t *testing.T) {
	t.Run("default when neither flag nor env set", func(t *testing.T) {
		cmd, v := batchSizeCmd()
		got, err := resolveResultBatchSize(cmd, *v)
		if err != nil || got != defaultResultBatchSize {
			t.Fatalf("got %d, err %v; want %d, nil", got, err, defaultResultBatchSize)
		}
	})

	t.Run("explicit flag wins over env", func(t *testing.T) {
		t.Setenv("BN_RESULT_BATCH_SIZE", "7")
		cmd, v := batchSizeCmd()
		if err := cmd.Flags().Set("result-batch-size", "5"); err != nil {
			t.Fatalf("set flag: %v", err)
		}
		got, err := resolveResultBatchSize(cmd, *v)
		if err != nil || got != 5 {
			t.Fatalf("got %d, err %v; want 5, nil (flag overrides env)", got, err)
		}
	})

	t.Run("env used when flag unset", func(t *testing.T) {
		t.Setenv("BN_RESULT_BATCH_SIZE", "8")
		cmd, v := batchSizeCmd()
		got, err := resolveResultBatchSize(cmd, *v)
		if err != nil || got != 8 {
			t.Fatalf("got %d, err %v; want 8, nil", got, err)
		}
	})

	t.Run("empty env fails loud", func(t *testing.T) {
		t.Setenv("BN_RESULT_BATCH_SIZE", "")
		cmd, v := batchSizeCmd()
		if _, err := resolveResultBatchSize(cmd, *v); err == nil {
			t.Fatal("empty BN_RESULT_BATCH_SIZE accepted; want an error")
		}
	})

	t.Run("non-integer env fails loud", func(t *testing.T) {
		t.Setenv("BN_RESULT_BATCH_SIZE", "lots")
		cmd, v := batchSizeCmd()
		if _, err := resolveResultBatchSize(cmd, *v); err == nil {
			t.Fatal("non-integer BN_RESULT_BATCH_SIZE accepted; want an error")
		}
	})

	t.Run("below one fails loud", func(t *testing.T) {
		t.Setenv("BN_RESULT_BATCH_SIZE", "0")
		cmd, v := batchSizeCmd()
		if _, err := resolveResultBatchSize(cmd, *v); err == nil {
			t.Fatal("batch size 0 accepted; want an error")
		}
	})
}

func TestResolveResultBatchTimeout(t *testing.T) {
	t.Run("default when neither flag nor env set", func(t *testing.T) {
		cmd, v := batchTimeoutCmd()
		got, err := resolveResultBatchTimeout(cmd, *v)
		if err != nil || got != defaultResultBatchTimeout {
			t.Fatalf("got %s, err %v; want %s, nil", got, err, defaultResultBatchTimeout)
		}
	})

	t.Run("explicit flag wins over env", func(t *testing.T) {
		t.Setenv("BN_RESULT_BATCH_TIMEOUT", "1s")
		cmd, v := batchTimeoutCmd()
		if err := cmd.Flags().Set("result-batch-timeout", "250ms"); err != nil {
			t.Fatalf("set flag: %v", err)
		}
		got, err := resolveResultBatchTimeout(cmd, *v)
		if err != nil || got != 250*time.Millisecond {
			t.Fatalf("got %s, err %v; want 250ms, nil (flag overrides env)", got, err)
		}
	})

	t.Run("env used when flag unset", func(t *testing.T) {
		t.Setenv("BN_RESULT_BATCH_TIMEOUT", "500ms")
		cmd, v := batchTimeoutCmd()
		got, err := resolveResultBatchTimeout(cmd, *v)
		if err != nil || got != 500*time.Millisecond {
			t.Fatalf("got %s, err %v; want 500ms, nil", got, err)
		}
	})

	t.Run("empty env fails loud", func(t *testing.T) {
		t.Setenv("BN_RESULT_BATCH_TIMEOUT", "")
		cmd, v := batchTimeoutCmd()
		if _, err := resolveResultBatchTimeout(cmd, *v); err == nil {
			t.Fatal("empty BN_RESULT_BATCH_TIMEOUT accepted; want an error")
		}
	})

	t.Run("unparseable duration fails loud", func(t *testing.T) {
		t.Setenv("BN_RESULT_BATCH_TIMEOUT", "soon")
		cmd, v := batchTimeoutCmd()
		if _, err := resolveResultBatchTimeout(cmd, *v); err == nil {
			t.Fatal("non-duration BN_RESULT_BATCH_TIMEOUT accepted; want an error")
		}
	})

	t.Run("non-positive fails loud", func(t *testing.T) {
		t.Setenv("BN_RESULT_BATCH_TIMEOUT", "0s")
		cmd, v := batchTimeoutCmd()
		if _, err := resolveResultBatchTimeout(cmd, *v); err == nil {
			t.Fatal("zero BN_RESULT_BATCH_TIMEOUT accepted; want an error")
		}
	})
}
