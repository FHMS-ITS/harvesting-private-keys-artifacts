package main

import (
	"fmt"
	"os"
	"strconv"

	"bn/internal/pgstore"
)

func applyLiveSlideCaps() error {
	jobTargetMs := pgstore.LiveSlideJobTargetMs()
	maxEmbeddedSigs := pgstore.LiveSlideMaxEmbeddedSigs()
	if env, ok := os.LookupEnv("BN_LIVE_SLIDE_JOB_TARGET_MS"); ok {
		v, err := strconv.Atoi(env)
		if err != nil {
			return fmt.Errorf("BN_LIVE_SLIDE_JOB_TARGET_MS %q: %w", env, err)
		}
		if v < 1 {
			return fmt.Errorf("BN_LIVE_SLIDE_JOB_TARGET_MS must be >= 1, got %d", v)
		}
		jobTargetMs = v
	}
	if env, ok := os.LookupEnv("BN_LIVE_SLIDE_MAX_EMBEDDED_SIGS"); ok {
		v, err := strconv.Atoi(env)
		if err != nil {
			return fmt.Errorf("BN_LIVE_SLIDE_MAX_EMBEDDED_SIGS %q: %w", env, err)
		}
		if v < 1 {
			return fmt.Errorf("BN_LIVE_SLIDE_MAX_EMBEDDED_SIGS must be >= 1, got %d", v)
		}
		maxEmbeddedSigs = v
	}
	pgstore.SetLiveSlideCaps(jobTargetMs, maxEmbeddedSigs)
	return nil
}
