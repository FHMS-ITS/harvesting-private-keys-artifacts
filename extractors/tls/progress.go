package main

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"os"

	"producer"
)

const (
	progressFileName = "progress.json"
	progressVersion  = 1
)

type Progress struct {
	Version        int               `json:"version"`
	CompletedFiles map[string]string `json:"completed_files"`
	UpdatedAt      int64             `json:"updated_at"`
}

func (p *Progress) MarkComplete(path, hash string) {
	if p.CompletedFiles == nil {
		p.CompletedFiles = map[string]string{}
	}
	p.CompletedFiles[path] = hash
}

func (p Progress) IsComplete(path, hash string) bool {
	h, ok := p.CompletedFiles[path]
	return ok && h == hash
}

func ComputeFileHash(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", fmt.Errorf("ComputeFileHash: open %s: %w", path, err)
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", fmt.Errorf("ComputeFileHash: read %s: %w", path, err)
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func LoadProgress(stateDir string) (Progress, bool, error) {
	var p Progress
	ok, err := producer.LoadJSON(stateDir, progressFileName, &p)
	if err != nil {
		return Progress{}, false, err
	}
	if !ok {
		return Progress{}, false, nil
	}
	return p, true, nil
}

func WriteProgress(stateDir string, p Progress) error {
	return producer.WriteJSONAtomic(stateDir, progressFileName, p)
}

func writeFile(path, content string) error {
	return os.WriteFile(path, []byte(content), 0o644)
}
