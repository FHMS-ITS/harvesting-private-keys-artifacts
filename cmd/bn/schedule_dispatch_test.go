package main

import (
	"context"
	"testing"
	"time"

	"bn/internal/pgstore"
)

func TestScheduleDispatchCmdAppliesLiveSlideCaps(t *testing.T) {
	origTarget := pgstore.LiveSlideJobTargetMs()
	origMax := pgstore.LiveSlideMaxEmbeddedSigs()
	t.Cleanup(func() { pgstore.SetLiveSlideCaps(origTarget, origMax) })
	pgstore.SetLiveSlideCaps(origTarget, origMax)

	t.Setenv("BN_LIVE_SLIDE_MAX_EMBEDDED_SIGS", "250000")

	cmd := scheduleDispatchCmd()
	cmd.SilenceUsage, cmd.SilenceErrors = true, true
	cmd.SetArgs([]string{
		"--pg-url", "postgres://localhost:1/unused",
		"--amqp-url", "amqp://localhost:1/",
	})

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	if err := cmd.ExecuteContext(ctx); err == nil {
		t.Fatal("want a connection failure against the dummy Postgres, got nil")
	}
	if got := pgstore.LiveSlideMaxEmbeddedSigs(); got != 250000 {
		t.Errorf("schedule-dispatch did not honor BN_LIVE_SLIDE_MAX_EMBEDDED_SIGS: cap = %d, want 250000 "+
			"(the dispatcher must call applyLiveSlideCaps before planning windows)", got)
	}
}
