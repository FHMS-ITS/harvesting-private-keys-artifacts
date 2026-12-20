package backfill

import v1 "bn/schemas/gen/go/biased_nonces/v1"

const interleaveWindowRecords = 64

const interleaveWindowMaxSigs = 8_000_000

type pendingRecord struct {
	submissionID string
	offset       int
	chunks       []*v1.Bundle
	next         int
	sigsLeft     int
}

func interleaveChunks(window, maxSigs int, next func() (*pendingRecord, error), emit func(*pendingRecord, *v1.Bundle) error) error {
	active := make([]*pendingRecord, 0, window)
	buffered := 0
	eof := false
	rr := 0
	var lookahead *pendingRecord

	for {
		for !eof && len(active) < window {
			rc := lookahead
			if rc != nil {
				lookahead = nil
			} else {
				var err error
				if rc, err = next(); err != nil {
					return err
				}
			}
			if rc == nil {
				eof = true
				break
			}
			if len(active) > 0 && buffered+rc.sigsLeft > maxSigs {
				lookahead = rc
				break
			}
			active = append(active, rc)
			buffered += rc.sigsLeft
		}
		if len(active) == 0 {
			return nil
		}
		if rr >= len(active) {
			active = compactPending(active)
			rr = 0
			continue
		}
		rc := active[rr]
		if rc == nil {
			rr++
			continue
		}
		chunk := rc.chunks[rc.next]
		rc.chunks[rc.next] = nil
		rc.next++
		n := len(chunk.Signatures)
		buffered -= n
		rc.sigsLeft -= n
		if err := emit(rc, chunk); err != nil {
			return err
		}
		if rc.next >= len(rc.chunks) {
			active[rr] = nil
		}
		rr++
	}
}

func compactPending(active []*pendingRecord) []*pendingRecord {
	out := active[:0]
	for _, rc := range active {
		if rc != nil {
			out = append(out, rc)
		}
	}
	return out
}
