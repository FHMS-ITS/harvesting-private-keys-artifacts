package producer

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
)

func LoadJSON(stateDir, filename string, v any) (bool, error) {
	path := filepath.Join(stateDir, filename)
	b, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("LoadJSON: read %s: %w", path, err)
	}
	if err := json.Unmarshal(b, v); err != nil {
		return false, fmt.Errorf("LoadJSON: parse %s: %w", path, err)
	}
	return true, nil
}

func WriteJSONAtomic(stateDir, filename string, v any) error {
	if err := os.MkdirAll(stateDir, 0o755); err != nil {
		return fmt.Errorf("WriteJSONAtomic: mkdir %s: %w", stateDir, err)
	}
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return fmt.Errorf("WriteJSONAtomic: marshal: %w", err)
	}
	finalPath := filepath.Join(stateDir, filename)
	tmp, err := os.CreateTemp(stateDir, filename+".*.tmp")
	if err != nil {
		return fmt.Errorf("WriteJSONAtomic: tempfile: %w", err)
	}
	tmpPath := tmp.Name()
	cleanup := func() { _ = os.Remove(tmpPath) }
	if _, err := tmp.Write(b); err != nil {
		_ = tmp.Close()
		cleanup()
		return fmt.Errorf("WriteJSONAtomic: write %s: %w", tmpPath, err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		cleanup()
		return fmt.Errorf("WriteJSONAtomic: fsync %s: %w", tmpPath, err)
	}
	if err := tmp.Close(); err != nil {
		cleanup()
		return fmt.Errorf("WriteJSONAtomic: close %s: %w", tmpPath, err)
	}
	if err := os.Rename(tmpPath, finalPath); err != nil {
		cleanup()
		return fmt.Errorf("WriteJSONAtomic: rename %s -> %s: %w", tmpPath, finalPath, err)
	}
	return nil
}
