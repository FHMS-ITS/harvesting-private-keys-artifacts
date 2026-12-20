package openintel

import (
	"context"
	"encoding/hex"
	"fmt"
	"time"

	bnv1 "bn/schemas/gen/go/biased_nonces/v1"

	"github.com/zmap/dns"
)

const defaultMaxSigsPerBundle = 256

const flushEverySigs = 100_000

type submitter struct {
	ctx        context.Context
	sink       SubmitSink
	buf        *PubkeyBuffer
	sinceFlush int
}

func newSubmitter(ctx context.Context, sink SubmitSink, maxSigsPerBundle int) *submitter {
	s := &submitter{ctx: ctx, sink: sink}
	s.buf = NewPubkeyBuffer(maxSigsPerBundle, 0, func(b *bnv1.Bundle) error {
		return sink.Submit(ctx, b)
	})
	return s
}

type sigProvenance struct {
	name        string
	typeCovered string
}

func sigMetadata(p sigProvenance, m []byte) map[string]string {
	md := map[string]string{
		"name":         p.name,
		"type_covered": p.typeCovered,
	}
	if len(m) > 0 {
		md["m"] = hex.EncodeToString(m)
	}
	return md
}

func (s *submitter) onSig(sr dns.SigResult, prov sigProvenance) error {
	entry, err := ConvertSigResult(sr)
	if err != nil {
		return fmt.Errorf("submitter: convert verified signature: %w", err)
	}
	entry.signature.Metadata = sigMetadata(prov, sr.M)
	if err := s.buf.Add(time.Now(), entry); err != nil {
		return err
	}
	s.sinceFlush++
	if s.sinceFlush >= flushEverySigs {
		return s.flush()
	}
	return nil
}

func (s *submitter) flush() error {
	s.sinceFlush = 0
	return s.buf.FlushAll()
}

func (s *submitter) checkpoint() error {
	if err := s.buf.FlushAll(); err != nil {
		return err
	}
	s.sinceFlush = 0
	return s.sink.Checkpoint()
}

func (s *submitter) close() error {
	if err := s.buf.FlushAll(); err != nil {
		return err
	}
	return s.sink.Close()
}
