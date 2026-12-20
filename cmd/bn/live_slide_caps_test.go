package main

import (
	"os"
	"testing"

	"bn/internal/pgstore"
)

func TestApplyLiveSlideCaps(t *testing.T) {
	origTarget := pgstore.LiveSlideJobTargetMs()
	origMax := pgstore.LiveSlideMaxEmbeddedSigs()
	t.Cleanup(func() { pgstore.SetLiveSlideCaps(origTarget, origMax) })

	t.Run("unset keeps the compiled defaults", func(t *testing.T) {
		pgstore.SetLiveSlideCaps(origTarget, origMax)
		os.Unsetenv("BN_LIVE_SLIDE_JOB_TARGET_MS")
		os.Unsetenv("BN_LIVE_SLIDE_MAX_EMBEDDED_SIGS")
		if err := applyLiveSlideCaps(); err != nil {
			t.Fatalf("unset env → unexpected error: %v", err)
		}
		if got := pgstore.LiveSlideJobTargetMs(); got != origTarget {
			t.Errorf("target cap = %d, want unchanged default %d", got, origTarget)
		}
		if got := pgstore.LiveSlideMaxEmbeddedSigs(); got != origMax {
			t.Errorf("message cap = %d, want unchanged default %d", got, origMax)
		}
	})

	t.Run("valid overrides are applied", func(t *testing.T) {
		pgstore.SetLiveSlideCaps(origTarget, origMax)
		t.Setenv("BN_LIVE_SLIDE_JOB_TARGET_MS", "45000")
		t.Setenv("BN_LIVE_SLIDE_MAX_EMBEDDED_SIGS", "250000")
		if err := applyLiveSlideCaps(); err != nil {
			t.Fatalf("valid env → unexpected error: %v", err)
		}
		if got := pgstore.LiveSlideJobTargetMs(); got != 45000 {
			t.Errorf("target cap = %d, want 45000", got)
		}
		if got := pgstore.LiveSlideMaxEmbeddedSigs(); got != 250000 {
			t.Errorf("message cap = %d, want 250000", got)
		}
	})

	t.Run("only the set var overrides; the other keeps its default", func(t *testing.T) {
		pgstore.SetLiveSlideCaps(origTarget, origMax)
		os.Unsetenv("BN_LIVE_SLIDE_MAX_EMBEDDED_SIGS")
		t.Setenv("BN_LIVE_SLIDE_JOB_TARGET_MS", "30000")
		if err := applyLiveSlideCaps(); err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if got := pgstore.LiveSlideJobTargetMs(); got != 30000 {
			t.Errorf("target cap = %d, want 30000", got)
		}
		if got := pgstore.LiveSlideMaxEmbeddedSigs(); got != origMax {
			t.Errorf("message cap = %d, want unchanged default %d", got, origMax)
		}
	})

	t.Run("rejected values fail loud without mutating the caps", func(t *testing.T) {
		for _, tc := range []struct{ name, envKey, val string }{
			{"non-integer target", "BN_LIVE_SLIDE_JOB_TARGET_MS", "lots"},
			{"empty target", "BN_LIVE_SLIDE_JOB_TARGET_MS", ""},
			{"zero target", "BN_LIVE_SLIDE_JOB_TARGET_MS", "0"},
			{"negative target", "BN_LIVE_SLIDE_JOB_TARGET_MS", "-1"},
			{"non-integer max", "BN_LIVE_SLIDE_MAX_EMBEDDED_SIGS", "lots"},
			{"empty max", "BN_LIVE_SLIDE_MAX_EMBEDDED_SIGS", ""},
			{"zero max", "BN_LIVE_SLIDE_MAX_EMBEDDED_SIGS", "0"},
			{"negative max", "BN_LIVE_SLIDE_MAX_EMBEDDED_SIGS", "-5"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				pgstore.SetLiveSlideCaps(origTarget, origMax)
				os.Unsetenv("BN_LIVE_SLIDE_JOB_TARGET_MS")
				os.Unsetenv("BN_LIVE_SLIDE_MAX_EMBEDDED_SIGS")
				t.Setenv(tc.envKey, tc.val)
				if err := applyLiveSlideCaps(); err == nil {
					t.Fatalf("%s=%q → nil error, want failure", tc.envKey, tc.val)
				}
				if got := pgstore.LiveSlideJobTargetMs(); got != origTarget {
					t.Errorf("target cap = %d, want unchanged %d after a rejected value", got, origTarget)
				}
				if got := pgstore.LiveSlideMaxEmbeddedSigs(); got != origMax {
					t.Errorf("message cap = %d, want unchanged %d after a rejected value", got, origMax)
				}
			})
		}
	})
}
