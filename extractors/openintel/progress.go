package openintel

import (
	"fmt"
	"io"
	"strconv"
	"sync"
	"sync/atomic"
	"time"
)

type progressState struct {
	w          io.Writer
	start      time.Time
	totalFiles int
	totalBytes int64
	doneFiles  atomic.Int64
}

type syncWriter struct {
	mu sync.Mutex
	w  io.Writer
}

func (s *syncWriter) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.w.Write(p)
}

type progress struct {
	st     *progressState
	prefix string

	curFile  string
	curRows  int64
	lastEmit time.Time
}

const progressInterval = 3 * time.Second

func newProgressState(w io.Writer, start time.Time) *progressState {
	st := &progressState{start: start}
	if w != nil {
		st.w = &syncWriter{w: w}
	}
	return st
}

func (st *progressState) root() *progress { return &progress{st: st} }

func (st *progressState) newWorkerProgress(i, parallelism int) *progress {
	p := &progress{st: st}
	if parallelism > 1 {
		p.prefix = fmt.Sprintf("[w%d] ", i)
	}
	return p
}

func (p *progress) enabled() bool { return p != nil && p.st != nil && p.st.w != nil }

func (p *progress) discovered(todoFiles int, todoBytes int64, doneFiles int) {
	if !p.enabled() {
		return
	}
	p.st.totalFiles = todoFiles
	p.st.totalBytes = todoBytes

	msg := fmt.Sprintf("discovered %d file(s), %s to process", todoFiles, humanBytes(todoBytes))
	if doneFiles > 0 {
		msg += fmt.Sprintf("; skipped %d already done", doneFiles)
	}
	p.emit(msg)
}

func (p *progress) beginFile(name string, totalRows int64) {
	if !p.enabled() {
		return
	}
	p.curFile = name
	p.curRows = totalRows
	p.lastEmit = time.Time{}
	p.emit(fmt.Sprintf("processing %s (%s rows)", name, humanCount64(totalRows)))
}

func (p *progress) reading(rowsDone int64, rrsigs int) {
	if !p.enabled() || !p.throttle() {
		return
	}
	var pct float64
	if p.curRows > 0 {
		pct = 100 * float64(rowsDone) / float64(p.curRows)
	}
	p.emit(fmt.Sprintf("  reading %.0f%% · %s/%s rows · %s ECC RRSIGs",
		pct, humanCount64(rowsDone), humanCount64(p.curRows), humanCount(rrsigs)))
}

func (p *progress) beginVerify(total int) {
	if !p.enabled() {
		return
	}
	p.lastEmit = time.Now()
	p.emit(fmt.Sprintf("  verifying %s RRSIGs", humanCount(total)))
}

func (p *progress) verifying(done, total, submitted int) {
	if !p.enabled() || !p.throttle() {
		return
	}
	var pct float64
	if total > 0 {
		pct = 100 * float64(done) / float64(total)
	}
	p.emit(fmt.Sprintf("  verifying %.0f%% · %s/%s · submitted %s",
		pct, humanCount(done), humanCount(total), humanCount(submitted)))
}

func (p *progress) throttle() bool {
	now := time.Now()
	if now.Sub(p.lastEmit) < progressInterval {
		return false
	}
	p.lastEmit = now
	return true
}

func (p *progress) verified(name string, s Stats) {
	if !p.enabled() {
		return
	}
	done := int(p.st.doneFiles.Add(1))
	total := p.st.totalFiles

	var eta string
	if done > 0 && done < total {
		per := time.Since(p.st.start) / time.Duration(done)
		eta = " · ETA ~" + humanDuration(per*time.Duration(total-done))
	}
	p.emit(fmt.Sprintf("verified [%d/%d] %s · seen %s submitted %s dropped %s%s",
		done, total, name,
		humanCount(s.TotalECCRRSIG), humanCount(s.Submitted), humanCount(s.totalDropped()), eta))
}

func (p *progress) emit(msg string) {
	if !p.enabled() {
		return
	}
	fmt.Fprintf(p.st.w, "openintel: %s%s\n", p.prefix, msg)
}

func humanCount(n int) string {
	switch {
	case n >= 1_000_000:
		return fmt.Sprintf("%.1fM", float64(n)/1e6)
	case n >= 1_000:
		return fmt.Sprintf("%.1fk", float64(n)/1e3)
	default:
		return strconv.Itoa(n)
	}
}

func humanCount64(n int64) string {
	switch {
	case n >= 1_000_000:
		return fmt.Sprintf("%.1fM", float64(n)/1e6)
	case n >= 1_000:
		return fmt.Sprintf("%.1fk", float64(n)/1e3)
	default:
		return strconv.FormatInt(n, 10)
	}
}

func humanBytes(b int64) string {
	const unit = 1024
	if b < unit {
		return fmt.Sprintf("%d B", b)
	}
	div, exp := int64(unit), 0
	for n := b / unit; n >= unit; n /= unit {
		div *= unit
		exp++
	}
	return fmt.Sprintf("%.1f %ciB", float64(b)/float64(div), "KMGTPE"[exp])
}

func humanDuration(d time.Duration) string {
	d = d.Round(time.Second)
	switch {
	case d < time.Minute:
		return fmt.Sprintf("%ds", int(d.Seconds()))
	case d < time.Hour:
		return fmt.Sprintf("%dm", int(d.Minutes()))
	default:
		return fmt.Sprintf("%dh%dm", int(d.Hours()), int(d.Minutes())%60)
	}
}
