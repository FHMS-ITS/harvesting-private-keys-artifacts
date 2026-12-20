package registryboot_test

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"bn/internal/pgstore"
	"bn/internal/registryboot"
)

type fakeMarker struct {
	state pgstore.RegistryState
	calls []string

	beginErr error
}

func (m *fakeMarker) RegistryState(context.Context) (pgstore.RegistryState, error) {
	m.calls = append(m.calls, "read")
	return m.state, nil
}

func (m *fakeMarker) BeginRegistrySession(_ context.Context, needsRebuild bool, hostBootID string) error {
	m.calls = append(m.calls, "begin")
	if err := m.beginErr; err != nil {
		return err
	}
	m.state.NeedsRebuild = m.state.NeedsRebuild || needsRebuild
	m.state.Running = true
	m.state.HostBootID = hostBootID
	return nil
}

func (m *fakeMarker) ClearRegistryRebuild(context.Context) error {
	m.calls = append(m.calls, "clear")
	m.state.NeedsRebuild = false
	return nil
}

func (m *fakeMarker) EndRegistrySession(context.Context) error {
	m.calls = append(m.calls, "end")
	m.state.Running = false
	return nil
}

func steps(m *fakeMarker, rebuildErr, flushErr error) (rebuild func(context.Context) error, flush func() error) {
	rebuild = func(context.Context) error {
		m.calls = append(m.calls, "rebuild")
		return rebuildErr
	}
	flush = func() error {
		m.calls = append(m.calls, "flush")
		return flushErr
	}
	return rebuild, flush
}

func TestPrepare_CleanShutdownRunsNoRebuild(t *testing.T) {
	m := &fakeMarker{state: pgstore.RegistryState{NeedsRebuild: false, Running: false}}
	rebuild, flush := steps(m, nil, nil)
	if err := registryboot.Prepare(context.Background(), m, "boot-1", rebuild, flush); err != nil {
		t.Fatalf("Prepare: %v", err)
	}
	if got, want := strings.Join(m.calls, ","), "read,begin"; got != want {
		t.Errorf("calls = %q, want %q (no rebuild after a clean shutdown)", got, want)
	}
}

func TestPrepare_ProcessDiedSameHostRunsNoRebuild(t *testing.T) {
	m := &fakeMarker{state: pgstore.RegistryState{Running: true, HostBootID: "boot-1"}}
	rebuild, flush := steps(m, nil, nil)
	if err := registryboot.Prepare(context.Background(), m, "boot-1", rebuild, flush); err != nil {
		t.Fatalf("Prepare: %v", err)
	}
	for _, c := range m.calls {
		if c == "rebuild" {
			t.Fatalf("rebuilt after a process death on an unchanged host; calls = %v", m.calls)
		}
	}
}

func TestPrepare_HostDiedRunsRebuildThenFlushThenClear(t *testing.T) {
	m := &fakeMarker{state: pgstore.RegistryState{Running: true, HostBootID: "boot-OLD"}}
	rebuild, flush := steps(m, nil, nil)
	if err := registryboot.Prepare(context.Background(), m, "boot-NEW", rebuild, flush); err != nil {
		t.Fatalf("Prepare: %v", err)
	}
	if got, want := strings.Join(m.calls, ","), "read,begin,rebuild,flush,clear"; got != want {
		t.Errorf("calls = %q, want %q", got, want)
	}
}

func TestPrepare_FailedRebuildDoesNotClearTheFlag(t *testing.T) {
	m := &fakeMarker{state: pgstore.RegistryState{NeedsRebuild: true}}
	rebuild, flush := steps(m, errors.New("boom"), nil)
	if err := registryboot.Prepare(context.Background(), m, "boot-1", rebuild, flush); err == nil {
		t.Fatal("Prepare returned nil after the rebuild failed; want the error propagated")
	}
	for _, c := range m.calls {
		if c == "clear" {
			t.Fatalf("cleared the rebuild flag after a failed rebuild; calls = %v", m.calls)
		}
	}
	if !m.state.NeedsRebuild {
		t.Error("needs_rebuild = false after a failed rebuild; the next boot would skip the repair")
	}
}

func TestPrepare_FailedFlushDoesNotClearTheFlag(t *testing.T) {
	m := &fakeMarker{state: pgstore.RegistryState{NeedsRebuild: true}}
	rebuild, flush := steps(m, nil, errors.New("disk"))
	if err := registryboot.Prepare(context.Background(), m, "boot-1", rebuild, flush); err == nil {
		t.Fatal("Prepare returned nil after the flush failed; want the error propagated")
	}
	for _, c := range m.calls {
		if c == "clear" {
			t.Fatalf("cleared the rebuild flag after a failed flush; calls = %v", m.calls)
		}
	}
}

func TestPrepare_RejectsEmptyHostBootID(t *testing.T) {
	m := &fakeMarker{}
	rebuild, flush := steps(m, nil, nil)
	if err := registryboot.Prepare(context.Background(), m, "", rebuild, flush); err == nil {
		t.Fatal("Prepare accepted an empty host boot id; want a loud error")
	}
	if len(m.calls) != 0 {
		t.Errorf("touched the marker despite an empty host boot id: %v", m.calls)
	}
}

func TestFinish_FlushesThenEndsTheSession(t *testing.T) {
	m := &fakeMarker{state: pgstore.RegistryState{Running: true, HostBootID: "boot-1"}}
	_, flush := steps(m, nil, nil)
	if err := registryboot.Finish(context.Background(), m, flush, time.Minute); err != nil {
		t.Fatalf("Finish: %v", err)
	}
	if got, want := strings.Join(m.calls, ","), "flush,end"; got != want {
		t.Errorf("calls = %q, want %q", got, want)
	}
}

func TestFinish_FailedFlushLeavesTheSessionRunning(t *testing.T) {
	m := &fakeMarker{state: pgstore.RegistryState{Running: true, HostBootID: "boot-1"}}
	_, flush := steps(m, nil, errors.New("disk"))
	if err := registryboot.Finish(context.Background(), m, flush, time.Minute); err == nil {
		t.Fatal("Finish returned nil after the flush failed; want the error propagated")
	}
	for _, c := range m.calls {
		if c == "end" {
			t.Fatalf("ended the session after a failed flush; calls = %v", m.calls)
		}
	}
	if !m.state.Running {
		t.Error("running = false after a failed flush: a host crash now reads as a clean " +
			"shutdown and the next boot skips the repair")
	}
}

func TestReadHostBootID(t *testing.T) {
	dir := t.TempDir()
	for _, tc := range []struct {
		name    string
		content string
		write   bool
		want    string
		wantErr bool
	}{
		{name: "trimmed", content: "abc-123\n", write: true, want: "abc-123"},
		{name: "empty", content: "\n", write: true, wantErr: true},
		{name: "missing", write: false, wantErr: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(dir, tc.name)
			if tc.write {
				if err := os.WriteFile(path, []byte(tc.content), 0o600); err != nil {
					t.Fatalf("write: %v", err)
				}
			}
			got, err := registryboot.ReadHostBootID(path)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("ReadHostBootID(%q) = %q, want an error", tc.content, got)
				}
				return
			}
			if err != nil {
				t.Fatalf("ReadHostBootID: %v", err)
			}
			if got != tc.want {
				t.Errorf("ReadHostBootID = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestPrepare_BeginFailureAbortsBeforeRebuild(t *testing.T) {
	m := &fakeMarker{state: pgstore.RegistryState{NeedsRebuild: true}, beginErr: errors.New("pg down")}
	rebuild, flush := steps(m, nil, nil)
	if err := registryboot.Prepare(context.Background(), m, "boot-1", rebuild, flush); err == nil {
		t.Fatal("Prepare returned nil after the session write failed")
	}
	if got, want := strings.Join(m.calls, ","), "read,begin"; got != want {
		t.Errorf("calls = %q, want %q: nothing may run once the session record failed", got, want)
	}
}

func TestPrepare_RecordsTheCurrentHostBootID(t *testing.T) {
	m := &fakeMarker{state: pgstore.RegistryState{Running: true, HostBootID: "boot-OLD"}}
	rebuild, flush := steps(m, nil, nil)
	if err := registryboot.Prepare(context.Background(), m, "boot-NEW", rebuild, flush); err != nil {
		t.Fatalf("Prepare: %v", err)
	}
	if m.state.HostBootID != "boot-NEW" {
		t.Errorf("host_boot_id = %q after Prepare, want %q", m.state.HostBootID, "boot-NEW")
	}
}
