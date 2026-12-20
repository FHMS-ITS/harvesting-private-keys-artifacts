package testsig_test

import (
	"bytes"
	"math/big"
	"testing"

	"bn/internal/curve"
	"bn/internal/recover"
	"bn/internal/testsig"
)

func toRecoverSig(s testsig.Sig) recover.Sig {
	return recover.Sig{
		R:       new(big.Int).SetBytes(s.R),
		S:       new(big.Int).SetBytes(s.S),
		MsgHash: new(big.Int).SetBytes(s.MsgHash),
	}
}

func TestECDSADupNonceRecoversPlantedKey(t *testing.T) {
	c := curve.Secp256k1
	a := testsig.ECDSANonce(t, 5, 11)
	b := testsig.ECDSANonce(t, 5, 13)
	if !bytes.Equal(a.R, b.R) {
		t.Fatalf("dup-nonce sigs must share r: a=%x b=%x", a.R, b.R)
	}
	pubkey := c.SEC1Compress(c.ScalarMulGenerator(testsig.PrivKey))
	got, ok, err := recover.RecoverDupNonce(c, pubkey, toRecoverSig(a), toRecoverSig(b), false)
	if err != nil {
		t.Fatalf("RecoverDupNonce: %v", err)
	}
	if !ok {
		t.Fatal("recovery failed for a genuine ECDSA dup-nonce pair")
	}
	want := make([]byte, c.FieldBytes())
	testsig.PrivKey.FillBytes(want)
	if !bytes.Equal(got, want) {
		t.Fatalf("recovered %x, want %x", got, want)
	}
}

func TestECDSAGloballyDistinctR(t *testing.T) {
	seen := map[string]bool{}
	add := func(sigs []testsig.Sig) {
		for _, s := range sigs {
			if seen[string(s.R)] {
				t.Fatalf("duplicate r %x", s.R)
			}
			seen[string(s.R)] = true
		}
	}
	add(testsig.ECDSA(t, 8))
	add(testsig.ECDSA(t, 8))
}

func TestSchnorrDupNonceRecoversPlantedKey(t *testing.T) {
	c := curve.Secp256k1
	a, pX := testsig.SchnorrNonce(t, 5, 11)
	b, _ := testsig.SchnorrNonce(t, 5, 13)
	if !bytes.Equal(a.R, b.R) {
		t.Fatalf("dup-nonce sigs must share r: a=%x b=%x", a.R, b.R)
	}
	got, ok, err := recover.RecoverDupNonceSchnorr(c, pX, toRecoverSig(a), toRecoverSig(b), true)
	if err != nil {
		t.Fatalf("RecoverDupNonceSchnorr: %v", err)
	}
	if !ok {
		t.Fatal("recovery failed for a genuine Schnorr dup-nonce pair")
	}
	dCanon, _ := c.EvenYCanonical(testsig.PrivKey)
	want := make([]byte, c.FieldBytes())
	dCanon.FillBytes(want)
	if !bytes.Equal(got, want) {
		t.Fatalf("recovered %x, want %x", got, want)
	}
}

func TestECDSACrossKeyReuseRecoversOtherKey(t *testing.T) {
	c := curve.Secp256k1
	const sharedNonce = 7
	a := testsig.ECDSANonceKey(t, 0xA11CE, sharedNonce, 11)
	b := testsig.ECDSANonceKey(t, 0xB0B, sharedNonce, 13)
	if !bytes.Equal(a.Sig.R, b.Sig.R) {
		t.Fatalf("a shared nonce must share r: a=%x b=%x", a.Sig.R, b.Sig.R)
	}
	if bytes.Equal(a.Pubkey, b.Pubkey) {
		t.Fatal("fixture keys must be distinct")
	}
	k, ok := recover.NonceFromKey(c, new(big.Int).SetBytes(a.Priv), toRecoverSig(a.Sig))
	if !ok {
		t.Fatal("NonceFromKey failed for a genuine signature")
	}
	got, ok, err := recover.KeyFromKnownNonce(c, k, toRecoverSig(b.Sig), b.Pubkey)
	if err != nil || !ok {
		t.Fatalf("KeyFromKnownNonce: ok=%v err=%v", ok, err)
	}
	if !bytes.Equal(got, b.Priv) {
		t.Fatalf("recovered %x, want B's key %x", got, b.Priv)
	}
}

func TestSchnorrGloballyDistinctR(t *testing.T) {
	seen := map[string]bool{}
	for _, s := range testsig.Schnorr(t, 8) {
		if seen[string(s.R)] {
			t.Fatalf("duplicate r %x", s.R)
		}
		seen[string(s.R)] = true
	}
}
