package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
)

type Progress struct {
	Version   int    `json:"version"`
	InputHash string `json:"input_hash"`
	NextLine  int    `json:"next_line"`
	UpdatedAt int64  `json:"updated_at"`
}

const progressFileName = "progress.json"

func ComputeInputHash(r io.Reader) (string, error) {
	h := sha256.New()
	if _, err := io.Copy(h, r); err != nil {
		return "", fmt.Errorf("ComputeInputHash: %w", err)
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func LoadProgress(stateDir string) (Progress, bool, error) {
	path := filepath.Join(stateDir, progressFileName)
	b, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return Progress{}, false, nil
	}
	if err != nil {
		return Progress{}, false, fmt.Errorf("LoadProgress: read %s: %w", path, err)
	}
	var p Progress
	if err := json.Unmarshal(b, &p); err != nil {
		return Progress{}, false, fmt.Errorf("LoadProgress: parse %s: %w", path, err)
	}
	return p, true, nil
}

func WriteProgress(stateDir string, p Progress) error {
	if err := os.MkdirAll(stateDir, 0o755); err != nil {
		return fmt.Errorf("WriteProgress: mkdir %s: %w", stateDir, err)
	}
	b, err := json.MarshalIndent(p, "", "  ")
	if err != nil {
		return fmt.Errorf("WriteProgress: marshal: %w", err)
	}
	finalPath := filepath.Join(stateDir, progressFileName)
	tmp, err := os.CreateTemp(stateDir, progressFileName+".*.tmp")
	if err != nil {
		return fmt.Errorf("WriteProgress: tempfile: %w", err)
	}
	tmpPath := tmp.Name()
	cleanup := func() { _ = os.Remove(tmpPath) }
	if _, err := tmp.Write(b); err != nil {
		_ = tmp.Close()
		cleanup()
		return fmt.Errorf("WriteProgress: write %s: %w", tmpPath, err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		cleanup()
		return fmt.Errorf("WriteProgress: fsync %s: %w", tmpPath, err)
	}
	if err := tmp.Close(); err != nil {
		cleanup()
		return fmt.Errorf("WriteProgress: close %s: %w", tmpPath, err)
	}
	if err := os.Rename(tmpPath, finalPath); err != nil {
		cleanup()
		return fmt.Errorf("WriteProgress: rename %s -> %s: %w", tmpPath, finalPath, err)
	}
	return nil
}

func ResumeOrStart(stateDir, currentInputHash string) (int, error) {
	p, ok, err := LoadProgress(stateDir)
	if err != nil {
		return 0, err
	}
	if !ok {
		return 0, nil
	}
	if p.InputHash != currentInputHash {
		return 0, fmt.Errorf("ResumeOrStart: input_hash mismatch (progress.json=%s, current=%s); clear --state-dir or re-align the input file", p.InputHash, currentInputHash)
	}
	return p.NextLine, nil
}
