package eddsa

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha3"
	"crypto/sha512"
	"encoding/hex"
	"math/big"
	"testing"

	"github.com/cloudflare/circl/sign/ed448"
)

func leToBig(le []byte) *big.Int {
	be := make([]byte, len(le))
	for i := range le {
		be[len(le)-1-i] = le[i]
	}
	return new(big.Int).SetBytes(be)
}

func TestEd25519ScalarMulBaseMatchesStdlib(t *testing.T) {
	for n := 0; n < 16; n++ {
		seed := make([]byte, 32)
		for i := range seed {
			seed[i] = byte(n*31 + i*7 + 1)
		}
		priv := ed25519.NewKeyFromSeed(seed)
		pub := []byte(priv.Public().(ed25519.PublicKey))

		h := sha512.Sum512(seed)
		s := append([]byte(nil), h[:32]...)
		s[0] &= 248
		s[31] &= 127
		s[31] |= 64
		a := leToBig(s)

		got := Ed25519.ScalarMulBaseEncoded(a)
		if !bytes.Equal(got, pub) {
			t.Fatalf("seed %d: ScalarMulBaseEncoded(a) != stdlib pubkey\n got %x\nwant %x", n, got, pub)
		}
	}
}

func TestEd448ScalarMulBaseMatchesRFC8032Vector(t *testing.T) {
	mustHex := func(s string) []byte {
		b, err := hex.DecodeString(s)
		if err != nil {
			t.Fatalf("bad hex: %v", err)
		}
		return b
	}
	seed := mustHex("6c82a562cb808d10d632be89c8513ebf6c929f34ddfa8c9f63c9960ef6e348a3528c8a3fcc2f044e39a3fc5b94492f8f032e7549a20098f95b")
	wantPub := mustHex("5fd7449b59b461fd2ce787ec616ad46a1da1342485a70e1f8a0ea75d80e96778edf124769b46c7061bd6783df1e50f6cd1fa1abeafe8256180")

	h := sha3.NewSHAKE256()
	h.Write(seed)
	digest := make([]byte, 114)
	h.Read(digest)
	s := append([]byte(nil), digest[:57]...)
	s[0] &= 0xFC
	s[55] |= 0x80
	s[56] = 0
	a := leToBig(s)

	if got := Ed448.ScalarMulBaseEncoded(a); !bytes.Equal(got, wantPub) {
		t.Fatalf("Ed448 ScalarMulBaseEncoded(a) != RFC 8032 pubkey\n got %x\nwant %x", got, wantPub)
	}
}

func TestOrderMatchesBackend(t *testing.T) {
	for _, c := range All {
		n := c.Order()
		a := big.NewInt(123456789)
		if !bytes.Equal(c.ScalarMulBaseEncoded(a), c.ScalarMulBaseEncoded(new(big.Int).Add(a, n))) {
			t.Fatalf("%s: (a+L)·B must equal a·B", c.CanonicalName())
		}
		if !bytes.Equal(c.ScalarMulBaseEncoded(n), c.ScalarMulBaseEncoded(big.NewInt(0))) {
			t.Fatalf("%s: L·B must be the identity", c.CanonicalName())
		}
	}
}

func TestPointIsValid(t *testing.T) {
	for _, c := range All {
		enc := c.ScalarMulBaseEncoded(big.NewInt(42))
		if !c.PointIsValid(enc) {
			t.Fatalf("%s: a real point encoding must validate", c.CanonicalName())
		}
		if c.PointIsValid(enc[:len(enc)-1]) {
			t.Fatalf("%s: a short encoding must be rejected", c.CanonicalName())
		}
	}
}

func TestFromIntAndMetadata(t *testing.T) {
	if c, ok := FromInt(8); !ok || c != Ed25519 {
		t.Fatalf("FromInt(8) = (%d, %v), want Ed25519", c, ok)
	}
	if c, ok := FromInt(9); !ok || c != Ed448 {
		t.Fatalf("FromInt(9) = (%d, %v), want Ed448", c, ok)
	}
	if _, ok := FromInt(1); ok {
		t.Fatalf("FromInt(1) (a Weierstrass curve) must not resolve to an EdDSA curve")
	}
	if Ed25519.EncodingLen() != 32 || Ed448.EncodingLen() != 57 {
		t.Fatalf("encoding lengths must be 32/57")
	}
	if Ed25519.CanonicalName() != "edwards25519" || Ed448.CanonicalName() != "edwards448" {
		t.Fatalf("canonical names must be edwards25519/edwards448")
	}
}

func TestChallengeConstructsVerifiableSignatures(t *testing.T) {
	t.Run("Ed25519", func(t *testing.T) {
		L := Ed25519.Order()
		seed := make([]byte, 32)
		for i := range seed {
			seed[i] = byte(13*i + 7)
		}
		priv := ed25519.NewKeyFromSeed(seed)
		pub := []byte(priv.Public().(ed25519.PublicKey))
		H := sha512.Sum512(seed)
		sc := append([]byte(nil), H[:32]...)
		sc[0] &= 248
		sc[31] &= 127
		sc[31] |= 64
		a := leToBig(sc)
		prefix := H[32:]
		M := []byte("ed25519 challenge byte-lock vector")
		rh := sha512.New()
		rh.Write(prefix)
		rh.Write(M)
		r := new(big.Int).Mod(leToBig(rh.Sum(nil)), L)
		rEnc := Ed25519.ScalarMulBaseEncoded(r)
		e := Ed25519.Challenge(rEnc, pub, M)
		s := new(big.Int).Mod(new(big.Int).Add(r, new(big.Int).Mul(e, a)), L)
		sig := append(append([]byte(nil), rEnc...), littleEndian(s, 32)...)
		if !ed25519.Verify(ed25519.PublicKey(pub), M, sig) {
			t.Fatalf("Ed25519: signature built with Challenge failed stdlib verify")
		}
	})

	t.Run("Ed448", func(t *testing.T) {
		L := Ed448.Order()
		seed, err := hex.DecodeString("6c82a562cb808d10d632be89c8513ebf6c929f34ddfa8c9f63c9960ef6e348a3528c8a3fcc2f044e39a3fc5b94492f8f032e7549a20098f95b")
		if err != nil {
			t.Fatal(err)
		}
		x := sha3.NewSHAKE256()
		x.Write(seed)
		H := make([]byte, 114)
		x.Read(H)
		sc := append([]byte(nil), H[:57]...)
		sc[0] &= 0xFC
		sc[55] |= 0x80
		sc[56] = 0
		a := leToBig(sc)
		prefix := H[57:114]
		pub := Ed448.ScalarMulBaseEncoded(a)
		M := []byte("ed448 challenge byte-lock vector")
		xr := sha3.NewSHAKE256()
		xr.Write([]byte("SigEd448"))
		xr.Write([]byte{0x00, 0x00})
		xr.Write(prefix)
		xr.Write(M)
		rbuf := make([]byte, 114)
		xr.Read(rbuf)
		r := new(big.Int).Mod(leToBig(rbuf), L)
		rEnc := Ed448.ScalarMulBaseEncoded(r)
		e := Ed448.Challenge(rEnc, pub, M)
		s := new(big.Int).Mod(new(big.Int).Add(r, new(big.Int).Mul(e, a)), L)
		sig := append(append([]byte(nil), rEnc...), littleEndian(s, 57)...)
		if !ed448.Verify(ed448.PublicKey(pub), M, sig, "") {
			t.Fatalf("Ed448: signature built with Challenge failed circl verify")
		}
	})
}

func TestDroppedPrefixNonce(t *testing.T) {
	M := []byte("dropped-prefix nonce byte-lock vector")
	cases := []struct {
		curve  Curve
		width  int
		digest func() []byte
	}{
		{Ed25519, 32, func() []byte { d := sha512.Sum512(M); return d[:] }},
		{Ed448, 57, func() []byte {
			x := sha3.NewSHAKE256()
			x.Write(M)
			b := make([]byte, 114)
			x.Read(b)
			return b
		}},
	}
	for _, tc := range cases {
		t.Run(tc.curve.CanonicalName(), func(t *testing.T) {
			want := make([]byte, tc.width)
			new(big.Int).Mod(leToBig(tc.digest()), tc.curve.Order()).FillBytes(want)
			got := tc.curve.DroppedPrefixNonce(M)
			if !bytes.Equal(got, want) {
				t.Fatalf("%s: DroppedPrefixNonce\n got %x\nwant %x", tc.curve.CanonicalName(), got, want)
			}
			if enc := tc.curve.ScalarMulBaseEncoded(new(big.Int).SetBytes(got)); !tc.curve.PointIsValid(enc) {
				t.Fatalf("%s: candidate c·B is not a valid point encoding", tc.curve.CanonicalName())
			}
		})
	}
}
