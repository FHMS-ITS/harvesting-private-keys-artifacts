package pgstore

import (
	"context"
	"fmt"
)

type RegistryState struct {
	NeedsRebuild bool
	Running      bool
	HostBootID   string
}

func (st RegistryState) RebuildOwed(hostBootID string) bool {
	return st.NeedsRebuild || (st.Running && st.HostBootID != hostBootID)
}

func (s *Store) RegistryState(ctx context.Context) (RegistryState, error) {
	var st RegistryState
	if err := s.pool.QueryRow(ctx,
		`SELECT needs_rebuild, running, host_boot_id FROM bn.registry_state WHERE singleton`).
		Scan(&st.NeedsRebuild, &st.Running, &st.HostBootID); err != nil {
		return RegistryState{}, fmt.Errorf("read registry state: %w", err)
	}
	return st, nil
}

func (s *Store) BeginRegistrySession(ctx context.Context, needsRebuild bool, hostBootID string) error {
	if hostBootID == "" {
		return fmt.Errorf("begin registry session: empty host boot id: a running session must " +
			"name its host, or the next boot's host-crash test compares against nothing and " +
			"reads a lost registry tail as a clean process death")
	}
	return s.execRegistryState(ctx, "begin registry session",
		`UPDATE bn.registry_state
		    SET needs_rebuild = needs_rebuild OR $1, running = TRUE, host_boot_id = $2
		  WHERE singleton`, needsRebuild, hostBootID)
}

func (s *Store) ClearRegistryRebuild(ctx context.Context) error {
	return s.execRegistryState(ctx, "clear registry rebuild",
		`UPDATE bn.registry_state SET needs_rebuild = FALSE WHERE singleton`)
}

func (s *Store) EndRegistrySession(ctx context.Context) error {
	return s.execRegistryState(ctx, "end registry session",
		`UPDATE bn.registry_state SET running = FALSE WHERE singleton`)
}

func (s *Store) RequireRegistryRebuild(ctx context.Context) error {
	return s.execRegistryState(ctx, "require registry rebuild",
		`UPDATE bn.registry_state SET needs_rebuild = TRUE WHERE singleton`)
}

func (s *Store) TruncateNonceRegistry(ctx context.Context) error {
	reg, err := s.nonceRegistryOrErr()
	if err != nil {
		return fmt.Errorf("clear registry: %w", err)
	}
	if err := s.RequireRegistryRebuild(ctx); err != nil {
		return fmt.Errorf("mark the registry as needing a rebuild before clearing it: %w", err)
	}
	if err := reg.DeleteAll(); err != nil {
		return fmt.Errorf("clear registry: %w", err)
	}
	return nil
}

func (s *Store) execRegistryState(ctx context.Context, what, sql string, args ...any) error {
	tag, err := s.pool.Exec(ctx, sql, args...)
	if err != nil {
		return fmt.Errorf("%s: %w", what, err)
	}
	if tag.RowsAffected() == 0 {
		return fmt.Errorf("%s: bn.registry_state has no singleton row", what)
	}
	return nil
}
