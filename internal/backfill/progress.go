package backfill

import (
	"io"
	"log/slog"
)

type countingReader struct {
	r io.Reader
	n int64
}

func (c *countingReader) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.n += int64(n)
	return n, err
}

type progressTracker struct {
	total   int64
	log     *slog.Logger
	lastPct int
}

func newProgressTracker(total int64, log *slog.Logger) *progressTracker {
	return &progressTracker{total: total, log: log, lastPct: -1}
}

func (p *progressTracker) report(bytesRead int64, processed int) {
	if p.total <= 0 {
		return
	}
	pct := int(bytesRead * 100 / p.total)
	if pct <= p.lastPct {
		return
	}
	p.lastPct = pct
	p.log.Info("backfill progress",
		"percent", pct,
		"bytes", bytesRead,
		"total", p.total,
		"processed", processed,
	)
}
