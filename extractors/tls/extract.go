package main

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"os"
	"time"

	bnv1 "bn/schemas/gen/go/biased_nonces/v1"
	"producer"
)

const maxLineBytes = 64 << 20

type extractStats struct {
	filesProcessed int
	filesSkipped   int
	linesRead      int
	skipped        int
	parseErrors    int
	dropped        int
	bundles        int
	signatures     int
}

type extractConfig struct {
	files    []string
	stateDir string
	maxSigs  int
	sink     producer.SubmitSink
	logw     io.Writer
}

func runExtract(ctx context.Context, cfg extractConfig) (extractStats, error) {
	var stats extractStats

	prog := Progress{Version: progressVersion}
	if cfg.stateDir != "" {
		loaded, ok, err := LoadProgress(cfg.stateDir)
		if err != nil {
			return stats, err
		}
		if ok {
			prog = loaded
		}
	}

	buf := producer.NewPubkeyBuffer(cfg.maxSigs, 0, func(b *bnv1.Bundle) error {
		if err := cfg.sink.Submit(ctx, b); err != nil {
			return fmt.Errorf("submit bundle (%d sigs): %w", len(b.Signatures), err)
		}
		stats.bundles++
		stats.signatures += len(b.Signatures)
		return nil
	})

	for _, path := range cfg.files {
		if err := ctx.Err(); err != nil {
			return stats, err
		}
		hash, err := ComputeFileHash(path)
		if err != nil {
			return stats, err
		}
		if prog.IsComplete(path, hash) {
			stats.filesSkipped++
			continue
		}
		if err := processFile(ctx, path, buf, cfg.logw, &stats); err != nil {
			return stats, err
		}
		stats.filesProcessed++

		if cfg.stateDir != "" {
			if err := buf.FlushAll(); err != nil {
				return stats, err
			}
			prog.MarkComplete(path, hash)
			if err := WriteProgress(cfg.stateDir, prog); err != nil {
				return stats, err
			}
		}
	}

	if err := buf.FlushAll(); err != nil {
		return stats, err
	}
	if err := cfg.sink.Close(); err != nil {
		return stats, fmt.Errorf("runExtract: close sink: %w", err)
	}
	return stats, nil
}

func processFile(ctx context.Context, path string, buf *producer.PubkeyBuffer, logw io.Writer, stats *extractStats) error {
	f, err := os.Open(path)
	if err != nil {
		return fmt.Errorf("processFile: open %s: %w", path, err)
	}
	defer f.Close()

	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 1<<20), maxLineBytes)
	lineNo := 0
	for sc.Scan() {
		if err := ctx.Err(); err != nil {
			return err
		}
		lineNo++
		stats.linesRead++
		line := sc.Bytes()
		if len(line) == 0 {
			continue
		}

		rec, ok, err := parseZgrabLine(line)
		if err != nil {
			stats.parseErrors++
			fmt.Fprintf(logw, "tls_extractor: %s:%d: parse error: %v\n", path, lineNo, err)
			continue
		}
		if !ok {
			stats.skipped++
			continue
		}
		entry, err := convertRecord(rec)
		if err != nil {
			stats.dropped++
			fmt.Fprintf(logw, "tls_extractor: %s:%d: dropped: %v\n", path, lineNo, err)
			continue
		}
		if err := buf.Add(time.Time{}, entry); err != nil {
			return fmt.Errorf("processFile: %s:%d: %w", path, lineNo, err)
		}
	}
	if err := sc.Err(); err != nil {
		return fmt.Errorf("processFile: scan %s: %w", path, err)
	}
	return nil
}
