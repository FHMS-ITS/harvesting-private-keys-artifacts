package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"testing"
)

func TestCompressUncompressedPoint_roundtrip(t *testing.T) {
	for _, tlsName := range []string{"P-256", "P-384", "P-521"} {
		t.Run(tlsName, func(t *testing.T) {
			ci, err := curveFromTLSName(tlsName)
			if err != nil {
				t.Fatal(err)
			}
			key, err := ecdsa.GenerateKey(ci.curve, rand.Reader)
			if err != nil {
				t.Fatal(err)
			}
			uncompressed := elliptic.Marshal(ci.curve, key.X, key.Y) //nolint:staticcheck
			want := elliptic.MarshalCompressed(ci.curve, key.X, key.Y)

			got, err := CompressUncompressedPoint(uncompressed, ci)
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if !bytes.Equal(got, want) {
				t.Fatalf("compressed = %x, want %x", got, want)
			}
			if len(got) != 1+ci.fieldBytes {
				t.Fatalf("compressed length = %d, want %d", len(got), 1+ci.fieldBytes)
			}
		})
	}
}

func TestCompressUncompressedPoint_rejects(t *testing.T) {
	ci, err := curveFromTLSName("P-256")
	if err != nil {
		t.Fatal(err)
	}
	key, err := ecdsa.GenerateKey(ci.curve, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	good := elliptic.Marshal(ci.curve, key.X, key.Y) //nolint:staticcheck

	t.Run("wrong_length", func(t *testing.T) {
		if _, err := CompressUncompressedPoint(good[:len(good)-1], ci); err == nil {
			t.Fatal("expected error for short input")
		}
	})
	t.Run("wrong_prefix", func(t *testing.T) {
		bad := bytes.Clone(good)
		bad[0] = 0x05
		if _, err := CompressUncompressedPoint(bad, ci); err == nil {
			t.Fatal("expected error for non-0x04 prefix")
		}
	})
	t.Run("off_curve", func(t *testing.T) {
		bad := bytes.Clone(good)
		bad[len(bad)-1] ^= 0xFF
		if _, err := CompressUncompressedPoint(bad, ci); err == nil {
			t.Fatal("expected error for off-curve point")
		}
	})
}
