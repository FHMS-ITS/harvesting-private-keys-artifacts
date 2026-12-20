package validate

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"math/big"
	"strings"
	"testing"

	"bn/internal/curve"
	eddsaPkg "bn/internal/eddsa"
	"bn/internal/testsig"
	v1 "bn/schemas/gen/go/biased_nonces/v1"
)

func testScalarBytes(seed uint64) []byte {
	h := sha256.Sum256(binary.BigEndian.AppendUint64(nil, seed))
	x := new(big.Int).SetBytes(h[:])
	n, _ := new(big.Int).SetString("FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141", 16)
	x.Mod(x, new(big.Int).Sub(n, big.NewInt(1)))
	x.Add(x, big.NewInt(1))
	out := make([]byte, 32)
	x.FillBytes(out)
	return out
}

func sign(c curve.Curve, d, k, m *big.Int) (r, s *big.Int) {
	n := c.Order()
	r = new(big.Int).Mod(c.ScalarMulGenerator(k).X, n)
	kInv := new(big.Int).ModInverse(k, n)
	rd := new(big.Int).Mul(r, d)
	s = new(big.Int).Add(m, rd)
	s.Mul(s, kInv)
	s.Mod(s, n)
	return r, s
}

func validBundle(c curve.Curve) *v1.Bundle {
	d := new(big.Int).SetBytes(testScalarBytes(2001))
	k := new(big.Int).SetBytes(testScalarBytes(2002))
	m := new(big.Int).SetBytes(testScalarBytes(2003))
	r, s := sign(c, d, k, m)
	fw := c.FieldBytes()
	rBytes := make([]byte, fw)
	sBytes := make([]byte, fw)
	mBytes := make([]byte, fw)
	r.FillBytes(rBytes)
	s.FillBytes(sBytes)
	m.FillBytes(mBytes)
	return &v1.Bundle{
		Pubkey:     c.SEC1Compress(c.Generator()),
		Curve:      v1.Curve(c),
		Algo:       v1.Algo_ALGO_ECDSA,
		Source:     "test-source",
		Signatures: []*v1.Signature{{MsgHash: mBytes, R: rBytes, S: sBytes}},
	}
}

func TestFullAcceptsValidBundle(t *testing.T) {
	if err := Full(validBundle(curve.Secp256k1), true); err != nil {
		t.Fatalf("Full rejected a valid bundle: %v", err)
	}
}

func TestFullEdDSAWidthsAndPairing(t *testing.T) {
	eddsaBundle := func(ec eddsaPkg.Curve, c v1.Curve, sigW int) *v1.Bundle {
		g := testsig.EdDSAMessage(t, ec, 5, 7, []byte("width-pairing-msg"))
		msgHash := g.MsgHash
		if sigW != ec.EncodingLen() {
			msgHash = make([]byte, sigW)
		}
		return &v1.Bundle{
			Pubkey: g.Pubkey,
			Curve:  c,
			Algo:   v1.Algo_ALGO_EDDSA,
			Source: "test-source",
			Signatures: []*v1.Signature{{
				MsgHash: msgHash, R: g.R, S: g.S,
				EddsaNonceHash: g.EddsaNonceHash,
				Metadata:       map[string]string{"m": hex.EncodeToString(g.M)},
			}},
		}
	}
	for _, ec := range eddsaPkg.All {
		w := ec.EncodingLen()
		if err := Full(eddsaBundle(ec, v1.Curve(ec), w), true); err != nil {
			t.Fatalf("%s: Full rejected a valid EdDSA bundle: %v", ec.CanonicalName(), err)
		}
		if err := Full(eddsaBundle(ec, v1.Curve(ec), w-1), true); err == nil {
			t.Fatalf("%s: Full accepted an EdDSA bundle with a short msg_hash", ec.CanonicalName())
		}
		if err := Full(eddsaBundle(ec, v1.Curve_CURVE_SECP256K1, w), true); err == nil {
			t.Fatalf("Full accepted EdDSA on a Weierstrass curve")
		}
	}
	b := validBundle(curve.Secp256k1)
	b.Curve = v1.Curve_CURVE_EDWARDS25519
	if err := Full(b, true); err == nil {
		t.Fatalf("Full accepted ECDSA on an Edwards curve")
	}
}

func TestFullEddsaNonceHashField(t *testing.T) {
	ec := eddsaPkg.Ed25519
	w := ec.EncodingLen()
	g := testsig.EdDSAMessage(t, ec, 5, 7, []byte("nonce-hash-field-msg"))
	eddsa := func(nonceHash []byte) *v1.Bundle {
		return &v1.Bundle{
			Pubkey: g.Pubkey,
			Curve:  v1.Curve(ec), Algo: v1.Algo_ALGO_EDDSA, Source: "test-source",
			Signatures: []*v1.Signature{{
				MsgHash: g.MsgHash, R: g.R, S: g.S,
				EddsaNonceHash: nonceHash,
				Metadata:       map[string]string{"m": hex.EncodeToString(g.M)},
			}},
		}
	}
	if err := Full(eddsa(g.EddsaNonceHash), true); err != nil {
		t.Fatalf("Full rejected a valid EdDSA bundle: %v", err)
	}
	if err := Full(eddsa(nil), true); err == nil {
		t.Fatal("Full accepted an EdDSA bundle with a missing eddsa_nonce_hash")
	}
	if err := Full(eddsa(make([]byte, w-1)), true); err == nil {
		t.Fatal("Full accepted an EdDSA bundle with a short eddsa_nonce_hash")
	}
	b := validBundle(curve.Secp256k1)
	b.Signatures[0].EddsaNonceHash = make([]byte, 32)
	if err := Full(b, true); err == nil {
		t.Fatal("Full accepted an ECDSA bundle carrying a stray eddsa_nonce_hash")
	}
	if err := Structural(eddsa(nil)); err == nil {
		t.Fatal("Structural accepted an EdDSA bundle with a missing eddsa_nonce_hash")
	}
}

func TestFullEddsaMessageM(t *testing.T) {
	for _, ec := range eddsaPkg.All {
		g := testsig.EdDSAMessage(t, ec, 5, 7, []byte("hello eddsa message"))
		build := func(mut func(*v1.Signature)) *v1.Bundle {
			sig := &v1.Signature{
				MsgHash: g.MsgHash, R: g.R, S: g.S, EddsaNonceHash: g.EddsaNonceHash,
				Metadata: map[string]string{"m": hex.EncodeToString(g.M)},
			}
			mut(sig)
			return &v1.Bundle{
				Pubkey: g.Pubkey, Curve: v1.Curve(ec), Algo: v1.Algo_ALGO_EDDSA,
				Source: "test-source", Signatures: []*v1.Signature{sig},
			}
		}
		if err := Full(build(func(*v1.Signature) {}), true); err != nil {
			t.Fatalf("%s: Full rejected a genuine EdDSA bundle: %v", ec.CanonicalName(), err)
		}
		w := ec.EncodingLen()
		cases := []struct {
			name    string
			mut     func(*v1.Signature)
			wantSub string
		}{
			{"missing m", func(s *v1.Signature) { delete(s.Metadata, "m") }, "requires metadata"},
			{"empty m", func(s *v1.Signature) { s.Metadata["m"] = "" }, "requires metadata"},
			{"nil metadata", func(s *v1.Signature) { s.Metadata = nil }, "requires metadata"},
			{"bad hex m", func(s *v1.Signature) { s.Metadata["m"] = "zz" }, "not valid hex"},
			{"m over cap", func(s *v1.Signature) {
				s.Metadata["m"] = hex.EncodeToString(make([]byte, maxEddsaMessageLen+1))
			}, "cap"},
			{"msg_hash not challenge", func(s *v1.Signature) { s.MsgHash = make([]byte, w) }, "challenge(R,A,M)"},
			{"eddsa_nonce_hash not dropped-prefix", func(s *v1.Signature) { s.EddsaNonceHash = make([]byte, w) }, "droppedPrefixNonce(M)"},
		}
		for _, tc := range cases {
			err := Full(build(tc.mut), true)
			if err == nil {
				t.Errorf("%s/%s: Full accepted an invalid EdDSA bundle", ec.CanonicalName(), tc.name)
				continue
			}
			if !strings.Contains(err.Error(), tc.wantSub) {
				t.Errorf("%s/%s: error %q does not mention %q — check not isolated", ec.CanonicalName(), tc.name, err, tc.wantSub)
			}
		}
	}
	b := validBundle(curve.Secp256k1)
	b.Signatures[0].Metadata = map[string]string{"m": hex.EncodeToString([]byte("x"))}
	if err := Full(b, true); err == nil {
		t.Error("Full accepted an ECDSA bundle carrying a stray metadata[\"m\"]")
	}
}

func TestStructuralEddsaMessageM(t *testing.T) {
	ec := eddsaPkg.Ed25519
	g := testsig.EdDSAMessage(t, ec, 5, 7, []byte("structural eddsa"))
	build := func(mut func(*v1.Signature)) *v1.Bundle {
		sig := &v1.Signature{
			MsgHash: g.MsgHash, R: g.R, S: g.S, EddsaNonceHash: g.EddsaNonceHash,
			Metadata: map[string]string{"m": hex.EncodeToString(g.M)},
		}
		mut(sig)
		return &v1.Bundle{
			Pubkey: g.Pubkey, Curve: v1.Curve(ec), Algo: v1.Algo_ALGO_EDDSA,
			Source: "test-source", Signatures: []*v1.Signature{sig},
		}
	}
	if err := Structural(build(func(*v1.Signature) {})); err != nil {
		t.Fatalf("Structural rejected a valid EdDSA bundle: %v", err)
	}
	if err := Structural(build(func(s *v1.Signature) { delete(s.Metadata, "m") })); err == nil {
		t.Error("Structural accepted an EdDSA bundle with no m")
	}
	if err := Structural(build(func(s *v1.Signature) { s.Metadata["m"] = "" })); err == nil {
		t.Error("Structural accepted an EdDSA bundle with empty m")
	}
	if err := Structural(build(func(s *v1.Signature) {
		s.Metadata["m"] = hex.EncodeToString([]byte("mismatch"))
	})); err != nil {
		t.Errorf("Structural should accept a present-but-non-binding m: %v", err)
	}
	b := validBundle(curve.Secp256k1)
	b.Signatures[0].Metadata = map[string]string{"m": "00"}
	if err := Structural(b); err == nil {
		t.Error("Structural accepted an ECDSA bundle carrying a stray m")
	}
}

func TestFullAcceptsSchnorrXOnlyPubkey(t *testing.T) {
	c := curve.Secp256k1
	b := validBundle(c)
	b.Algo = v1.Algo_ALGO_SCHNORR
	b.Pubkey = make([]byte, c.FieldBytes())
	if err := Full(b, true); err != nil {
		t.Fatalf("Full rejected a valid Schnorr bundle: %v", err)
	}
}

func TestFullAcceptsSchnorrOnEveryCurve(t *testing.T) {
	for _, c := range curve.All {
		c := c
		b := validBundle(c)
		b.Algo = v1.Algo_ALGO_SCHNORR
		b.Pubkey = make([]byte, c.FieldBytes())
		if err := Full(b, true); err != nil {
			t.Errorf("curve %d: Full rejected a valid Schnorr bundle: %v", c, err)
		}
	}
}

func TestFullRejects(t *testing.T) {
	c := curve.Secp256k1
	cases := []struct {
		name        string
		sourceKnown bool
		mutate      func(*v1.Bundle)
	}{
		{"unspecified curve", true, func(b *v1.Bundle) { b.Curve = v1.Curve_CURVE_UNSPECIFIED }},
		{"unspecified algo", true, func(b *v1.Bundle) { b.Algo = v1.Algo_ALGO_UNSPECIFIED }},
		{"unregistered source", false, func(b *v1.Bundle) {}},
		{"pooled sentinel source", true, func(b *v1.Bundle) { b.Source = "@pooled" }},
		{"any @-prefix source", true, func(b *v1.Bundle) { b.Source = "@anything" }},
		{"no signatures", true, func(b *v1.Bundle) { b.Signatures = nil }},
		{"short pubkey", true, func(b *v1.Bundle) { b.Pubkey = b.Pubkey[:len(b.Pubkey)-1] }},
		{"wrong r width", true, func(b *v1.Bundle) { b.Signatures[0].R = []byte{1, 2, 3} }},
	}
	for _, tc := range cases {
		b := validBundle(c)
		tc.mutate(b)
		if err := Full(b, tc.sourceKnown); err == nil {
			t.Errorf("%s: Full accepted an invalid bundle", tc.name)
		}
	}
}

func TestStructural(t *testing.T) {
	c := curve.Secp256k1
	if err := Structural(validBundle(c)); err != nil {
		t.Fatalf("Structural rejected a valid bundle: %v", err)
	}
	cases := []struct {
		name   string
		mutate func(*v1.Bundle)
	}{
		{"unspecified curve", func(b *v1.Bundle) { b.Curve = v1.Curve_CURVE_UNSPECIFIED }},
		{"empty pubkey", func(b *v1.Bundle) { b.Pubkey = nil }},
		{"empty r", func(b *v1.Bundle) { b.Signatures[0].R = nil }},
		{"pooled sentinel source", func(b *v1.Bundle) { b.Source = "@pooled" }},
	}
	for _, tc := range cases {
		b := validBundle(c)
		tc.mutate(b)
		if err := Structural(b); err == nil {
			t.Errorf("%s: Structural accepted an invalid bundle", tc.name)
		}
	}
}
