package registryboot

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"time"

	"bn/internal/pgstore"
)

const HostBootIDPath = "/proc/sys/kernel/random/boot_id"

type Marker interface {
	RegistryState(ctx context.Context) (pgstore.RegistryState, error)
	BeginRegistrySession(ctx context.Context, needsRebuild bool, hostBootID string) error
	ClearRegistryRebuild(ctx context.Context) error
	EndRegistrySession(ctx context.Context) error
}

func Prepare(ctx context.Context, m Marker, hostBootID string,
	rebuild func(context.Context) error, flush func() error) error {
	if hostBootID == "" {
		return fmt.Errorf("prepare nonce registry: empty host boot id")
	}
	st, err := m.RegistryState(ctx)
	if err != nil {
		return fmt.Errorf("prepare nonce registry: %w", err)
	}
	needsRebuild := st.RebuildOwed(hostBootID)
	if err := m.BeginRegistrySession(ctx, needsRebuild, hostBootID); err != nil {
		return fmt.Errorf("prepare nonce registry: %w", err)
	}
	if !needsRebuild {
		return nil
	}
	if err := rebuild(ctx); err != nil {
		return err
	}
	if err := flush(); err != nil {
		return fmt.Errorf("flush the nonce registry after rebuilding it: %w", err)
	}
	return m.ClearRegistryRebuild(ctx)
}

func Finish(ctx context.Context, m Marker, flush func() error, markerTimeout time.Duration) error {
	if err := flush(); err != nil {
		return fmt.Errorf("flush the nonce registry before shutdown: %w", err)
	}
	ctx, cancel := context.WithTimeout(ctx, markerTimeout)
	defer cancel()
	return m.EndRegistrySession(ctx)
}

func ReadHostBootID(path string) (string, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return "", fmt.Errorf("read host boot id from %q: %w", path, err)
	}
	id := string(bytes.TrimSpace(raw))
	if id == "" {
		return "", fmt.Errorf("read host boot id from %q: empty; a running session must name "+
			"its host, or the next boot cannot tell a lost registry tail from a clean "+
			"process death", path)
	}
	return id, nil
}
