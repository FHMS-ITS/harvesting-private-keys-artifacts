package curve

import (
	"crypto/elliptic"
	"errors"
	"math/big"
	"testing"
)

func TestGeneratorTimesOneIsGenerator(t *testing.T) {
	c := Secp256k1
	got := c.ScalarMulGenerator(big.NewInt(1))
	if !got.Equal(c.Generator()) {
		t.Fatalf("1·G = %+v, want generator %+v", got, c.Generator())
	}
}

func TestGeneratorTimesTwoMatchesKnownVector(t *testing.T) {
	c := Secp256k1
	want := Point{
		X: mustHex("C6047F9441ED7D6D3045406E95C07CD85C778E4B8CEF3CA7ABAC09B95C709EE5"),
		Y: mustHex("1AE168FEA63DC339A3C58419466CEAEEF7F632653266D0E1236431A950CFE52A"),
	}
	if got := c.ScalarMulGenerator(big.NewInt(2)); !got.Equal(want) {
		t.Fatalf("2·G = %+v, want %+v", got, want)
	}
}

func TestOrderTimesGeneratorIsInfinity(t *testing.T) {
	c := Secp256k1
	if got := c.ScalarMulGenerator(c.Order()); !got.Infinity {
		t.Fatalf("n·G = %+v, want infinity", got)
	}
}

func TestSEC1CompressesGeneratorWithEvenYPrefix(t *testing.T) {
	c := Secp256k1
	want := bytesHex(t, "0279BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798")
	if got := c.SEC1Compress(c.Generator()); !bytesEqual(got, want) {
		t.Fatalf("SEC1Compress(G) = %x, want %x", got, want)
	}
}

func TestSEC1RoundTripsAScalarMultiple(t *testing.T) {
	c := Secp256k1
	q := c.ScalarMulGenerator(big.NewInt(123456789))
	enc := c.SEC1Compress(q)
	got, err := c.SEC1Decompress(enc)
	if err != nil {
		t.Fatalf("SEC1Decompress: %v", err)
	}
	if !got.Equal(q) {
		t.Fatalf("round-trip = %+v, want %+v", got, q)
	}
}

func TestSEC1DecompressRejectsBadLength(t *testing.T) {
	c := Secp256k1
	if _, err := c.SEC1Decompress([]byte{0x02, 0x00}); err == nil {
		t.Fatal("expected error on short input, got nil")
	}
}

func TestSEC1DecompressRejectsMalformed(t *testing.T) {
	c := Secp256k1
	w := c.FieldBytes()

	badPrefix := make([]byte, 1+w)
	badPrefix[0] = 0x04

	xTooBig := make([]byte, 1+w)
	xTooBig[0] = 0x02
	for i := 1; i < len(xTooBig); i++ {
		xTooBig[i] = 0xFF
	}

	offCurve := make([]byte, 1+w)
	offCurve[0] = 0x02
	offCurve[len(offCurve)-1] = 0x05

	cases := []struct {
		name string
		in   []byte
		want error
	}{
		{"bad prefix", badPrefix, ErrInvalidEncoding},
		{"x >= p", xTooBig, ErrInvalidEncoding},
		{"off-curve x", offCurve, ErrNotOnCurve},
	}
	for _, tc := range cases {
		if _, err := c.SEC1Decompress(tc.in); !errors.Is(err, tc.want) {
			t.Errorf("%s: err = %v, want %v", tc.name, err, tc.want)
		}
	}
}

func TestSEC1OddYUsesPrefix03(t *testing.T) {
	c := Secp256k1
	negG := c.ScalarMulGenerator(new(big.Int).Sub(c.Order(), big.NewInt(1)))
	want := bytesHex(t, "0379BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798")
	enc := c.SEC1Compress(negG)
	if !bytesEqual(enc, want) {
		t.Fatalf("SEC1Compress(−G) = %x, want %x", enc, want)
	}
	got, err := c.SEC1Decompress(enc)
	if err != nil {
		t.Fatalf("SEC1Decompress: %v", err)
	}
	if !got.Equal(negG) {
		t.Fatalf("odd-Y round-trip = %+v, want %+v", got, negG)
	}
}

func TestAllCurvesHaveConsistentParameters(t *testing.T) {
	for _, c := range All {
		if got := c.ScalarMulGenerator(c.Order()); !got.Infinity {
			t.Errorf("curve %d: n·G != infinity", c)
		}
		q := c.ScalarMulGenerator(big.NewInt(2))
		dec, err := c.SEC1Decompress(c.SEC1Compress(q))
		if err != nil {
			t.Errorf("curve %d: SEC1 round-trip: %v", c, err)
			continue
		}
		if !dec.Equal(q) {
			t.Errorf("curve %d: SEC1 round-trip mismatch", c)
		}
	}
}

func TestNISTCurvesMatchStdlib(t *testing.T) {
	cases := []struct {
		c   Curve
		std elliptic.Curve
	}{
		{Secp256r1, elliptic.P256()},
		{Secp384r1, elliptic.P384()},
		{Secp521r1, elliptic.P521()},
	}
	k := big.NewInt(0xC0FFEE)
	for _, tc := range cases {
		got := tc.c.ScalarMulGenerator(k)
		wx, wy := tc.std.ScalarBaseMult(k.Bytes())
		if got.X.Cmp(wx) != 0 || got.Y.Cmp(wy) != 0 {
			t.Errorf("curve %d: k·G = (%x, %x), stdlib = (%x, %x)", tc.c, got.X, got.Y, wx, wy)
		}
	}
}

func bytesHex(t *testing.T, s string) []byte {
	t.Helper()
	out := make([]byte, len(s)/2)
	for i := range out {
		b, ok := new(big.Int).SetString(s[2*i:2*i+2], 16)
		if !ok {
			t.Fatalf("bad hex byte in %q", s)
		}
		out[i] = byte(b.Int64())
	}
	return out
}

func bytesEqual(a, b []byte) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}
