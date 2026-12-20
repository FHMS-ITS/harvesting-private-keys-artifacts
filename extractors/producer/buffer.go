package producer

import (
	"time"

	bnv1 "bn/schemas/gen/go/biased_nonces/v1"
)

type SigEntry struct {
	Pubkey         []byte
	Curve          bnv1.Curve
	Algo           bnv1.Algo
	Source         string
	PubkeyMetadata map[string]string
	Signature      *bnv1.Signature
}

type pubkeyState struct {
	header    *bnv1.Bundle
	sigs      []*bnv1.Signature
	lastWrite time.Time
}

type PubkeyBuffer struct {
	maxSigs int
	idle    time.Duration
	flushFn func(*bnv1.Bundle) error

	state map[string]*pubkeyState
}

func NewPubkeyBuffer(maxSigs int, idle time.Duration, flushFn func(*bnv1.Bundle) error) *PubkeyBuffer {
	return &PubkeyBuffer{
		maxSigs: maxSigs,
		idle:    idle,
		flushFn: flushFn,
		state:   map[string]*pubkeyState{},
	}
}

func (b *PubkeyBuffer) Add(now time.Time, e SigEntry) error {
	key := string(e.Pubkey)
	st, ok := b.state[key]
	if !ok {
		st = &pubkeyState{
			header: &bnv1.Bundle{
				Pubkey:         e.Pubkey,
				Curve:          e.Curve,
				Algo:           e.Algo,
				Source:         e.Source,
				PubkeyMetadata: e.PubkeyMetadata,
			},
		}
		b.state[key] = st
	}
	st.sigs = append(st.sigs, e.Signature)
	st.lastWrite = now

	if len(st.sigs) >= b.maxSigs {
		return b.flushKey(key)
	}
	return nil
}

func (b *PubkeyBuffer) FlushIdle(now time.Time) error {
	keys := make([]string, 0, len(b.state))
	for k := range b.state {
		keys = append(keys, k)
	}
	for _, k := range keys {
		st := b.state[k]
		if now.Sub(st.lastWrite) >= b.idle {
			if err := b.flushKey(k); err != nil {
				return err
			}
		}
	}
	return nil
}

func (b *PubkeyBuffer) FlushAll() error {
	keys := make([]string, 0, len(b.state))
	for k := range b.state {
		keys = append(keys, k)
	}
	for _, k := range keys {
		if err := b.flushKey(k); err != nil {
			return err
		}
	}
	return nil
}

func (b *PubkeyBuffer) flushKey(key string) error {
	st, ok := b.state[key]
	if !ok || len(st.sigs) == 0 {
		return nil
	}
	st.header.Signatures = st.sigs
	delete(b.state, key)
	return b.flushFn(st.header)
}
