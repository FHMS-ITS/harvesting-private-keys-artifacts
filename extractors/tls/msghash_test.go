package main

import (
	"bytes"
	"testing"

	"producer"
)

func TestBitsToInt(t *testing.T) {
	ff := func(n int) []byte {
		b := make([]byte, n)
		for i := range b {
			b[i] = 0xFF
		}
		return b
	}

	for _, tc := range []struct {
		name     string
		digest   []byte
		qlenBits int
		want     []byte
	}{
		{
			name:     "p256_exact",
			digest:   ff(32),
			qlenBits: 256,
			want:     ff(32),
		},
		{
			name:     "p384_exact",
			digest:   ff(48),
			qlenBits: 384,
			want:     ff(48),
		},
		{
			name:     "p521_sha512_leftpad",
			digest:   ff(64),
			qlenBits: 521,
			want:     append([]byte{0x00, 0x00}, ff(64)...),
		},
		{
			name:     "hash_longer_than_qlen_shifts",
			digest:   append(ff(32), make([]byte, 16)...),
			qlenBits: 256,
			want:     ff(32),
		},
		{
			name:     "hash_shorter_leftpads",
			digest:   ff(32),
			qlenBits: 384,
			want:     append(make([]byte, 16), ff(32)...),
		},
		{
			name:     "p521_shift_by_7",
			digest:   ff(66),
			qlenBits: 521,
			want:     append([]byte{0x01}, ff(65)...),
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := producer.BitsToInt(tc.digest, tc.qlenBits)
			if !bytes.Equal(got, tc.want) {
				t.Fatalf("BitsToInt(%x, %d)\n got = %x\nwant = %x", tc.digest, tc.qlenBits, got, tc.want)
			}
		})
	}
}
