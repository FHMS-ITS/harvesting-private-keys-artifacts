package smallnonce

import (
	"bytes"
	"math/big"
	"testing"

	"bn/internal/curve"
	"bn/internal/eddsa"
	v1 "bn/schemas/gen/go/biased_nonces/v1"
)

func TestPubkeyProbeKeyECDSA(t *testing.T) {
	c := curve.Secp256k1
	pub := c.SEC1Compress(c.ScalarMulGenerator(big.NewInt(12345)))
	pk, err := PubkeyProbeKey(int(v1.Curve_CURVE_SECP256K1), v1.Algo_ALGO_ECDSA, pub)
	if err != nil {
		t.Fatalf("PubkeyProbeKey ECDSA: %v", err)
	}
	if !bytes.Equal(pk, pub[1:]) {
		t.Errorf("probe key = %x, want %x (pubkey with SEC1 prefix dropped)", pk, pub[1:])
	}
}

func TestPubkeyProbeKeySchnorr(t *testing.T) {
	c := curve.Secp256k1
	q := c.ScalarMulGenerator(big.NewInt(777))
	pubX := make([]byte, c.FieldBytes())
	q.X.FillBytes(pubX)
	pk, err := PubkeyProbeKey(int(v1.Curve_CURVE_SECP256K1), v1.Algo_ALGO_SCHNORR, pubX)
	if err != nil {
		t.Fatalf("PubkeyProbeKey Schnorr: %v", err)
	}
	if !bytes.Equal(pk, pubX) {
		t.Errorf("probe key = %x, want %x (x-only pubkey as-is)", pk, pubX)
	}
}

func TestPubkeyProbeKeyEdDSA(t *testing.T) {
	pub := eddsa.Ed25519.ScalarMulBaseEncoded(big.NewInt(42))
	pk, err := PubkeyProbeKey(int(v1.Curve_CURVE_EDWARDS25519), v1.Algo_ALGO_EDDSA, pub)
	if err != nil {
		t.Fatalf("PubkeyProbeKey EdDSA: %v", err)
	}
	if !bytes.Equal(pk, pub) {
		t.Errorf("probe key = %x, want %x (raw encoded point as-is, NOT bit-7-masked)", pk, pub)
	}
}

func TestPubkeyProbeKeyRejectsMalformed(t *testing.T) {
	c := curve.Secp256k1
	good := c.SEC1Compress(c.ScalarMulGenerator(big.NewInt(1)))
	cases := []struct {
		name   string
		curve  v1.Curve
		algo   v1.Algo
		pubkey []byte
	}{
		{"ecdsa empty", v1.Curve_CURVE_SECP256K1, v1.Algo_ALGO_ECDSA, nil},
		{"ecdsa short", v1.Curve_CURVE_SECP256K1, v1.Algo_ALGO_ECDSA, good[:10]},
		{"ecdsa uncompressed prefix", v1.Curve_CURVE_SECP256K1, v1.Algo_ALGO_ECDSA, append([]byte{0x04}, good[1:]...)},
		{"schnorr wrong len", v1.Curve_CURVE_SECP256K1, v1.Algo_ALGO_SCHNORR, good},
		{"eddsa wrong len", v1.Curve_CURVE_EDWARDS25519, v1.Algo_ALGO_EDDSA, good},
	}
	for _, tc := range cases {
		if _, err := PubkeyProbeKey(int(tc.curve), tc.algo, tc.pubkey); err == nil {
			t.Errorf("%s: PubkeyProbeKey = nil error, want a validation error", tc.name)
		}
	}
	if _, err := PubkeyProbeKey(999, v1.Algo_ALGO_ECDSA, good); err == nil {
		t.Errorf("unknown curve: PubkeyProbeKey = nil error, want fail-loud")
	}
}

func TestRecoverFromScalar(t *testing.T) {
	c := curve.Secp256k1
	pub := c.SEC1Compress(c.ScalarMulGenerator(big.NewInt(7)))
	priv, ok, err := RecoverFromScalar(int(v1.Curve_CURVE_SECP256K1), v1.Algo_ALGO_ECDSA, pub, 7)
	if err != nil || !ok {
		t.Fatalf("RecoverFromScalar ECDSA ok=%v err=%v, want true/nil", ok, err)
	}
	want := make([]byte, c.FieldBytes())
	big.NewInt(7).FillBytes(want)
	if !bytes.Equal(priv, want) {
		t.Errorf("ECDSA priv=%x, want %x", priv, want)
	}

	edPub := eddsa.Ed25519.ScalarMulBaseEncoded(big.NewInt(5))
	edPriv, ok, err := RecoverFromScalar(int(v1.Curve_CURVE_EDWARDS25519), v1.Algo_ALGO_EDDSA, edPub, 5)
	if err != nil || !ok {
		t.Fatalf("RecoverFromScalar EdDSA ok=%v err=%v, want true/nil", ok, err)
	}
	if !bytes.Equal(eddsa.Ed25519.ScalarMulBaseEncoded(new(big.Int).SetBytes(edPriv)), edPub) {
		t.Errorf("EdDSA recovered scalar does not reproduce pubkey")
	}

	if _, _, err := RecoverFromScalar(999, v1.Algo_ALGO_ECDSA, pub, 7); err == nil {
		t.Errorf("unknown curve: RecoverFromScalar = nil error, want fail-loud")
	}
	if _, _, err := RecoverFromScalar(int(v1.Curve_CURVE_SECP256K1), v1.Algo_ALGO_UNSPECIFIED, pub, 7); err == nil {
		t.Errorf("unspecified algo: RecoverFromScalar = nil error, want fail-loud")
	}
}
