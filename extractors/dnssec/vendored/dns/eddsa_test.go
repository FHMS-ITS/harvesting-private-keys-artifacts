// Patch test added by the biased-nonces project. NOT part of upstream
// zmap/dns. Exercises the EdDSA wire encoding (eddsa.go): that the
// extracted (e, R_enc, s) for a real signature satisfy the EdDSA group
// equation [s]B = R + [e]A — the relation the HNP solver depends on —
// and that the byte encoding matches ADR 0037 (R_enc raw, s/e big-endian
// at the curve width).

package dns

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha512"
	"math/big"
	"testing"

	"filippo.io/edwards25519"
	"github.com/cloudflare/circl/ecc/goldilocks"
	"github.com/cloudflare/circl/sign/ed448"
	"golang.org/x/crypto/sha3"
)

func reversed(b []byte) []byte {
	out := make([]byte, len(b))
	for i, x := range b {
		out[len(b)-1-i] = x
	}
	return out
}

// TestEddsaSigWire_Ed25519 signs a real Ed25519 message, runs the buffer
// through eddsaSigWire, and checks both the byte encoding and the group
// equation [s]B = R + [e]A on the extracted values.
func TestEddsaSigWire_Ed25519(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	m := []byte("biased-nonces Ed25519 group-equation fixture")
	sig := ed25519.Sign(priv, m)
	if !ed25519.Verify(pub, m, sig) {
		t.Fatal("reference Verify rejected our own signature")
	}

	rEnc, sBE, eBE, err := eddsaSigWire(ED25519, sig, pub, m)
	if err != nil {
		t.Fatalf("eddsaSigWire: %v", err)
	}
	if len(rEnc) != 32 || len(sBE) != 32 || len(eBE) != 32 {
		t.Fatalf("widths: rEnc=%d sBE=%d eBE=%d, want 32 each", len(rEnc), len(sBE), len(eBE))
	}
	// R_enc is the raw first half; s is the second half byte-reversed (LE -> BE).
	if !bytes.Equal(rEnc, sig[:32]) {
		t.Errorf("rEnc != sig[:32]")
	}
	if !bytes.Equal(reversed(sBE), sig[32:]) {
		t.Errorf("reversed(sBE) != sig[32:]")
	}

	// Group equation: [s]B == R + [e]A.
	A, err := new(edwards25519.Point).SetBytes(pub)
	if err != nil {
		t.Fatalf("decode A: %v", err)
	}
	R, err := new(edwards25519.Point).SetBytes(rEnc)
	if err != nil {
		t.Fatalf("decode R: %v", err)
	}
	sScalar, err := edwards25519.NewScalar().SetCanonicalBytes(reversed(sBE))
	if err != nil {
		t.Fatalf("decode s scalar: %v", err)
	}
	eScalar, err := edwards25519.NewScalar().SetCanonicalBytes(reversed(eBE))
	if err != nil {
		t.Fatalf("decode e scalar: %v", err)
	}
	lhs := new(edwards25519.Point).ScalarBaseMult(sScalar)
	eA := new(edwards25519.Point).ScalarMult(eScalar, A)
	rhs := new(edwards25519.Point).Add(R, eA)
	if lhs.Equal(rhs) != 1 {
		t.Fatal("Ed25519 group equation [s]B = R + [e]A failed: extracted e/s/R_enc are inconsistent")
	}
}

// TestEddsaSigWire_Ed448 is the Ed448 counterpart, using circl for the
// signature and goldilocks for the group-equation check.
func TestEddsaSigWire_Ed448(t *testing.T) {
	pub, priv, err := ed448.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	m := []byte("biased-nonces Ed448 group-equation fixture")
	sig := ed448.Sign(priv, m, "")
	if !ed448.Verify(pub, m, sig, "") {
		t.Fatal("reference Verify rejected our own signature")
	}

	rEnc, sBE, eBE, err := eddsaSigWire(ED448, sig, pub, m)
	if err != nil {
		t.Fatalf("eddsaSigWire: %v", err)
	}
	if len(rEnc) != 57 || len(sBE) != 57 || len(eBE) != 57 {
		t.Fatalf("widths: rEnc=%d sBE=%d eBE=%d, want 57 each", len(rEnc), len(sBE), len(eBE))
	}
	if !bytes.Equal(rEnc, sig[:57]) {
		t.Errorf("rEnc != sig[:57]")
	}
	if !bytes.Equal(reversed(sBE), sig[57:]) {
		t.Errorf("reversed(sBE) != sig[57:]")
	}

	// Group equation via goldilocks. Scalars are 56-byte little-endian
	// (ScalarSize); s and e are < L so the 57th (most-significant) byte of
	// the reversed encoding is zero and is dropped.
	A, err := goldilocks.FromBytes(pub)
	if err != nil {
		t.Fatalf("decode A: %v", err)
	}
	R, err := goldilocks.FromBytes(rEnc)
	if err != nil {
		t.Fatalf("decode R: %v", err)
	}
	var sScalar, eScalar goldilocks.Scalar
	sScalar.FromBytes(reversed(sBE)[:goldilocks.ScalarSize])
	eScalar.FromBytes(reversed(eBE)[:goldilocks.ScalarSize])
	var crv goldilocks.Curve
	lhs := crv.ScalarBaseMult(&sScalar)
	eA := crv.ScalarMult(&eScalar, A)
	rhs := crv.Add(R, eA)
	if !lhs.IsEqual(rhs) {
		t.Fatal("Ed448 group equation [s]B = R + [e]A failed: extracted e/s/R_enc are inconsistent")
	}
}

// TestEddsaDroppedPrefixNonce_Ed25519 pins the k=h "dropped-prefix" nonce
// candidate for Ed25519 to SHA512(M) mod L, big-endian at the 32-byte width —
// the value a broken signer that omits the secret prefix would use as its
// nonce. Pinned against filippo.io/edwards25519 (an independent implementation
// of the same wide LE reduction the impl uses), not internal self-consistency.
func TestEddsaDroppedPrefixNonce_Ed25519(t *testing.T) {
	m := []byte("biased-nonces k=h dropped-prefix Ed25519 fixture")

	// Independent reference: SHA512(M) reduced mod L via edwards25519's
	// SetUniformBytes (RFC 8032 wide LE reduction), then reversed LE->BE.
	digest := sha512.Sum512(m)
	s, err := edwards25519.NewScalar().SetUniformBytes(digest[:])
	if err != nil {
		t.Fatalf("SetUniformBytes: %v", err)
	}
	wantBE := reversed(s.Bytes()) // s.Bytes() is 32-byte canonical LE

	got, err := eddsaDroppedPrefixNonce(ED25519, m)
	if err != nil {
		t.Fatalf("eddsaDroppedPrefixNonce: %v", err)
	}
	if len(got) != 32 {
		t.Fatalf("width = %d, want 32", len(got))
	}
	if !bytes.Equal(got, wantBE) {
		t.Errorf("candidate = %x, want %x (SHA512(M) mod L, big-endian)", got, wantBE)
	}
}

// TestEddsaDroppedPrefixNonce_Ed448 pins the Ed448 k=h candidate to
// SHAKE256(M, 114) mod L448, big-endian at the 57-byte width — M hashed ALONE
// with NO dom4 prefix (the deliberate structural mirror of the Ed25519
// SHA512(M) candidate; biased-nonces decision 2026-08-15). Pinned against an
// independently derived L448 = 2^446 - c (RFC 8032), not the impl's constant.
func TestEddsaDroppedPrefixNonce_Ed448(t *testing.T) {
	m := []byte("biased-nonces k=h dropped-prefix Ed448 fixture")

	// SHAKE256(M, 114) — M alone, no dom4.
	x := sha3.NewShake256()
	x.Write(m)
	buf := make([]byte, 114)
	if _, err := x.Read(buf); err != nil {
		t.Fatalf("shake256: %v", err)
	}
	// Interpret little-endian, reduce mod an independently derived L448.
	l448 := new(big.Int).Lsh(big.NewInt(1), 446)
	c, _ := new(big.Int).SetString("13818066809895115352007386748515426880336692474882178609894547503885", 10)
	l448.Sub(l448, c)
	be := make([]byte, len(buf))
	for i, b := range buf {
		be[len(buf)-1-i] = b
	}
	n := new(big.Int).Mod(new(big.Int).SetBytes(be), l448)
	wantBE := make([]byte, 57)
	n.FillBytes(wantBE)

	got, err := eddsaDroppedPrefixNonce(ED448, m)
	if err != nil {
		t.Fatalf("eddsaDroppedPrefixNonce: %v", err)
	}
	if len(got) != 57 {
		t.Fatalf("width = %d, want 57", len(got))
	}
	if !bytes.Equal(got, wantBE) {
		t.Errorf("candidate = %x, want %x (SHAKE256(M,114) mod L448, big-endian)", got, wantBE)
	}
}

func TestEddsaDroppedPrefixNonce_RejectsNonEdDSA(t *testing.T) {
	if _, err := eddsaDroppedPrefixNonce(ECDSAP256SHA256, []byte("x")); err == nil {
		t.Error("non-EdDSA algorithm should be rejected")
	}
}

func TestEddsaSigWire_RejectsBadInput(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	m := []byte("x")
	sig := ed25519.Sign(priv, m)

	if _, _, _, err := eddsaSigWire(ED25519, sig[:63], pub, m); err == nil {
		t.Error("short signature buffer should be rejected")
	}
	if _, _, _, err := eddsaSigWire(ED25519, sig, pub[:31], m); err == nil {
		t.Error("short pubkey should be rejected")
	}
	if _, _, _, err := eddsaSigWire(ECDSAP256SHA256, sig, pub, m); err == nil {
		t.Error("non-EdDSA algorithm should be rejected")
	}
}
