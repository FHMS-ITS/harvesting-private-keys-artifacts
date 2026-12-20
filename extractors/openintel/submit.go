package openintel

import (
	"time"

	bnv1 "bn/schemas/gen/go/biased_nonces/v1"
)

type sigEntry struct {
	pubkey         []byte
	curve          bnv1.Curve
	algo           bnv1.Algo
	source         string
	pubkeyMetadata map[string]string
	signature      *bnv1.Signature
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

func (b *PubkeyBuffer) Add(now time.Time, e sigEntry) error {
	key := string(e.pubkey)
	st, ok := b.state[key]
	if !ok {
		st = &pubkeyState{
			header: &bnv1.Bundle{
				Pubkey:         e.pubkey,
				Curve:          e.curve,
				Algo:           e.algo,
				Source:         e.source,
				PubkeyMetadata: e.pubkeyMetadata,
			},
		}
		b.state[key] = st
	}
	st.sigs = append(st.sigs, e.signature)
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
