package pgstore_test

import (
	"context"
	"testing"

	"bn/internal/pgstore"
)

func resetRegistryState(t *testing.T) {
	t.Helper()
	if _, err := pool.Exec(context.Background(),
		`UPDATE bn.registry_state
		    SET needs_rebuild = TRUE, running = FALSE, host_boot_id = '' WHERE singleton`); err != nil {
		t.Fatalf("reset registry state: %v", err)
	}
}

func TestRegistryState_ReadsAllColumns(t *testing.T) {
	ctx := context.Background()
	resetRegistryState(t)
	s := newBareStore()
	if err := s.BeginRegistrySession(ctx, true, "boot-roundtrip"); err != nil {
		t.Fatalf("BeginRegistrySession: %v", err)
	}
	got, err := s.RegistryState(ctx)
	if err != nil {
		t.Fatalf("RegistryState: %v", err)
	}
	if want := (pgstore.RegistryState{NeedsRebuild: true, Running: true, HostBootID: "boot-roundtrip"}); got != want {
		t.Errorf("RegistryState = %+v, want %+v", got, want)
	}
}

func TestBeginRegistrySession_RecordsHostBootID(t *testing.T) {
	ctx := context.Background()
	resetRegistryState(t)
	s := newBareStore()
	if err := s.BeginRegistrySession(ctx, false, "boot-abc"); err != nil {
		t.Fatalf("BeginRegistrySession: %v", err)
	}
	got, err := s.RegistryState(ctx)
	if err != nil {
		t.Fatalf("RegistryState: %v", err)
	}
	if !got.Running {
		t.Error("running = false after BeginRegistrySession, want true")
	}
	if got.HostBootID != "boot-abc" {
		t.Errorf("host_boot_id = %q, want %q", got.HostBootID, "boot-abc")
	}
}

func TestBeginRegistrySession_NeverClearsAnOwedRebuild(t *testing.T) {
	ctx := context.Background()
	resetRegistryState(t)
	s := newBareStore()
	if err := s.BeginRegistrySession(ctx, false, "boot-abc"); err != nil {
		t.Fatalf("BeginRegistrySession: %v", err)
	}
	got, err := s.RegistryState(ctx)
	if err != nil {
		t.Fatalf("RegistryState: %v", err)
	}
	if !got.NeedsRebuild {
		t.Fatal("BeginRegistrySession(needs=false) cleared an already-owed rebuild; it may only raise")
	}
}

func TestClearRegistryRebuild(t *testing.T) {
	ctx := context.Background()
	resetRegistryState(t)
	s := newBareStore()
	if err := s.BeginRegistrySession(ctx, true, "boot-abc"); err != nil {
		t.Fatalf("BeginRegistrySession: %v", err)
	}
	if err := s.ClearRegistryRebuild(ctx); err != nil {
		t.Fatalf("ClearRegistryRebuild: %v", err)
	}
	got, err := s.RegistryState(ctx)
	if err != nil {
		t.Fatalf("RegistryState: %v", err)
	}
	if got.NeedsRebuild {
		t.Error("needs_rebuild = true after ClearRegistryRebuild, want false")
	}
	if !got.Running {
		t.Error("ClearRegistryRebuild cleared running too; it must only clear the rebuild flag")
	}
}

func TestEndRegistrySession_DoesNotSettleAnOwedRebuild(t *testing.T) {
	ctx := context.Background()
	resetRegistryState(t)
	s := newBareStore()
	if err := s.BeginRegistrySession(ctx, true, "boot-abc"); err != nil {
		t.Fatalf("BeginRegistrySession: %v", err)
	}
	if err := s.EndRegistrySession(ctx); err != nil {
		t.Fatalf("EndRegistrySession: %v", err)
	}
	got, err := s.RegistryState(ctx)
	if err != nil {
		t.Fatalf("RegistryState: %v", err)
	}
	if !got.NeedsRebuild {
		t.Error("a clean shutdown cleared an owed rebuild: a SIGTERM mid-rebuild would mark " +
			"the interrupted repair complete and the next boot would skip it")
	}
	if got.Running {
		t.Error("running = true after EndRegistrySession, want false")
	}
}

func TestEndRegistrySession_CleanShutdownOwesNothingAcrossAHostReboot(t *testing.T) {
	ctx := context.Background()
	resetRegistryState(t)
	s := newBareStore()
	if err := s.BeginRegistrySession(ctx, true, "boot-abc"); err != nil {
		t.Fatalf("BeginRegistrySession: %v", err)
	}
	if err := s.ClearRegistryRebuild(ctx); err != nil {
		t.Fatalf("ClearRegistryRebuild: %v", err)
	}
	if err := s.EndRegistrySession(ctx); err != nil {
		t.Fatalf("EndRegistrySession: %v", err)
	}
	got, err := s.RegistryState(ctx)
	if err != nil {
		t.Fatalf("RegistryState: %v", err)
	}
	if got.Running {
		t.Error("running = true after EndRegistrySession, want false")
	}
	if got.RebuildOwed("boot-xyz") {
		t.Error("a clean shutdown followed by a host reboot owes a rebuild; it must owe nothing")
	}
}

func TestRegistryStateBootDecision(t *testing.T) {
	ctx := context.Background()
	s := newBareStore()
	const thisBoot = "boot-current"

	for _, tc := range []struct {
		name        string
		setup       func(t *testing.T)
		wantRebuild bool
	}{
		{
			name: "host died while running",
			setup: func(t *testing.T) {
				resetRegistryState(t)
				if err := s.BeginRegistrySession(ctx, true, "boot-previous"); err != nil {
					t.Fatalf("begin: %v", err)
				}
				if err := s.ClearRegistryRebuild(ctx); err != nil {
					t.Fatalf("clear: %v", err)
				}
			},
			wantRebuild: true,
		},
		{
			name: "process died, host did not",
			setup: func(t *testing.T) {
				resetRegistryState(t)
				if err := s.BeginRegistrySession(ctx, true, thisBoot); err != nil {
					t.Fatalf("begin: %v", err)
				}
				if err := s.ClearRegistryRebuild(ctx); err != nil {
					t.Fatalf("clear: %v", err)
				}
			},
			wantRebuild: false,
		},
		{
			name: "rebuild interrupted",
			setup: func(t *testing.T) {
				resetRegistryState(t)
				if err := s.BeginRegistrySession(ctx, true, thisBoot); err != nil {
					t.Fatalf("begin: %v", err)
				}
			},
			wantRebuild: true,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tc.setup(t)
			st, err := s.RegistryState(ctx)
			if err != nil {
				t.Fatalf("RegistryState: %v", err)
			}
			got := st.RebuildOwed(thisBoot)
			if got != tc.wantRebuild {
				t.Errorf("boot decision = %v, want %v (state %+v)", got, tc.wantRebuild, st)
			}
		})
	}
}

func TestRequireRegistryRebuild(t *testing.T) {
	ctx := context.Background()
	resetRegistryState(t)
	s := newBareStore()
	if err := s.BeginRegistrySession(ctx, true, "boot-abc"); err != nil {
		t.Fatalf("BeginRegistrySession: %v", err)
	}
	if err := s.ClearRegistryRebuild(ctx); err != nil {
		t.Fatalf("ClearRegistryRebuild: %v", err)
	}
	if err := s.RequireRegistryRebuild(ctx); err != nil {
		t.Fatalf("RequireRegistryRebuild: %v", err)
	}
	got, err := s.RegistryState(ctx)
	if err != nil {
		t.Fatalf("RegistryState: %v", err)
	}
	if !got.NeedsRebuild {
		t.Error("needs_rebuild = false after RequireRegistryRebuild, want true")
	}
	if !got.Running || got.HostBootID != "boot-abc" {
		t.Errorf("RequireRegistryRebuild ended the live session: got {running:%v host_boot_id:%q}, "+
			"want it left running on boot-abc", got.Running, got.HostBootID)
	}
}

func TestBeginRegistrySession_RejectsEmptyHostBootID(t *testing.T) {
	resetRegistryState(t)
	if err := newBareStore().BeginRegistrySession(context.Background(), false, ""); err == nil {
		t.Fatal("BeginRegistrySession accepted an empty host boot id; want a loud error")
	}
}
