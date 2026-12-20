package smallnonce_test

import (
	"bytes"
	"io"
	"log/slog"
	"math/big"
	"path/filepath"
	"testing"

	"bn/internal/curve"
	"bn/internal/eddsa"
	"bn/internal/smallbloom"
	"bn/internal/smallnonce"
	v1 "bn/schemas/gen/go/biased_nonces/v1"
)

type roundtripCase struct {
	name     string
	curve    v1.Curve
	algo     v1.Algo
	pubkey   func(d *big.Int) []byte
	entry    func(k *big.Int) []byte
	rederive func(priv []byte) []byte
	order    *big.Int
	isEdDSA  bool
}

func weierCase(name string, cv v1.Curve, c curve.Curve, algo v1.Algo) roundtripCase {
	xOf := func(p curve.Point) []byte {
		b := make([]byte, c.FieldBytes())
		p.X.FillBytes(b)
		return b
	}
	rc := roundtripCase{name: name, curve: cv, algo: algo, order: c.Order()}
	rc.entry = func(k *big.Int) []byte { return xOf(c.ScalarMulGenerator(k)) }
	switch algo {
	case v1.Algo_ALGO_ECDSA:
		rc.pubkey = func(d *big.Int) []byte { return c.SEC1Compress(c.ScalarMulGenerator(d)) }
		rc.rederive = func(priv []byte) []byte {
			return c.SEC1Compress(c.ScalarMulGenerator(new(big.Int).SetBytes(priv)))
		}
	case v1.Algo_ALGO_SCHNORR:
		rc.pubkey = func(d *big.Int) []byte { return xOf(c.ScalarMulGenerator(d)) }
		rc.rederive = func(priv []byte) []byte { return xOf(c.ScalarMulGenerator(new(big.Int).SetBytes(priv))) }
	default:
		panic("weierCase: unsupported algo")
	}
	return rc
}

func edCase(name string, cv v1.Curve, ec eddsa.Curve) roundtripCase {
	return roundtripCase{
		name:     name,
		curve:    cv,
		algo:     v1.Algo_ALGO_EDDSA,
		pubkey:   func(d *big.Int) []byte { return ec.ScalarMulBaseEncoded(d) },
		entry:    func(k *big.Int) []byte { return ec.ScalarMulBaseEncoded(k) },
		rederive: func(priv []byte) []byte { return ec.ScalarMulBaseEncoded(new(big.Int).SetBytes(priv)) },
		order:    ec.Order(),
		isEdDSA:  true,
	}
}

func roundtripCases() []roundtripCase {
	return []roundtripCase{
		weierCase("secp256k1/ecdsa", v1.Curve_CURVE_SECP256K1, curve.Secp256k1, v1.Algo_ALGO_ECDSA),
		weierCase("secp256k1/schnorr", v1.Curve_CURVE_SECP256K1, curve.Secp256k1, v1.Algo_ALGO_SCHNORR),
		weierCase("secp256r1/ecdsa", v1.Curve_CURVE_SECP256R1, curve.Secp256r1, v1.Algo_ALGO_ECDSA),
		weierCase("secp384r1/ecdsa", v1.Curve_CURVE_SECP384R1, curve.Secp384r1, v1.Algo_ALGO_ECDSA),
		weierCase("secp521r1/ecdsa", v1.Curve_CURVE_SECP521R1, curve.Secp521r1, v1.Algo_ALGO_ECDSA),
		edCase("ed25519", v1.Curve_CURVE_EDWARDS25519, eddsa.Ed25519),
		edCase("ed448", v1.Curve_CURVE_EDWARDS448, eddsa.Ed448),
	}
}

func flipSignBit(enc []byte) []byte {
	t := append([]byte(nil), enc...)
	t[len(t)-1] ^= 0x80
	return t
}

func smallMagnitude(d, order *big.Int) *big.Int {
	dm := new(big.Int).Mod(d, order)
	twin := new(big.Int).Sub(order, dm)
	if twin.Cmp(dm) < 0 {
		return twin
	}
	return dm
}

func TestSmallPrivatekeyRoundtripProductionPath(t *testing.T) {
	const maxBits = 32
	probeFn := smallnonce.PubkeyProbeKeyFunc()
	recoverFn := smallnonce.SmallPrivatekeyRecoverFunc()

	for _, rc := range roundtripCases() {
		rc := rc
		t.Run(rc.name, func(t *testing.T) {
			confirmer, err := smallbloom.NewConfirmer(int16(rc.curve), maxBits)
			if err != nil {
				t.Fatalf("NewConfirmer(curve %d, maxBits %d): %v", rc.curve, maxBits, err)
			}

			ds := []*big.Int{
				big.NewInt(1), big.NewInt(2), big.NewInt(7),
				big.NewInt(1000003), big.NewInt((1 << 31) - 1),
			}
			for _, kappa := range []int64{7, 1000003} {
				ds = append(ds, new(big.Int).Sub(rc.order, big.NewInt(kappa)))
			}

			for _, d := range ds {
				kappa := smallMagnitude(d, rc.order)
				pub := rc.pubkey(d)

				probeKey, err := probeFn(rc.curve, rc.algo, pub)
				if err != nil {
					t.Fatalf("d=%s: PubkeyProbeKey: %v", d, err)
				}

				entry := rc.entry(kappa)
				matched := bytes.Equal(probeKey, entry)
				if !matched && rc.isEdDSA {
					matched = bytes.Equal(flipSignBit(probeKey), entry)
				}
				if !matched {
					t.Fatalf("d=%s (kappa=%s): probe key %x matches no Bloom entry for the nonce twin "+
						"(entry %x) — a real filter could miss this key (false negative)", d, kappa, probeKey, entry)
				}

				gotK, found, err := confirmer.Resolve(probeKey)
				if err != nil {
					t.Fatalf("d=%s: confirm Resolve errored (engine bug): %v", d, err)
				}
				if !found {
					t.Fatalf("d=%s (kappa=%s): confirm did not resolve a known small key — missed", d, kappa)
				}
				if gotK != kappa.Uint64() {
					t.Fatalf("d=%s: confirm resolved k=%d, want kappa=%s", d, gotK, kappa)
				}

				priv, ok, err := recoverFn(rc.curve, rc.algo, pub, gotK)
				if err != nil {
					t.Fatalf("d=%s: SmallPrivatekeyRecover errored: %v", d, err)
				}
				if !ok {
					t.Fatalf("d=%s: SmallPrivatekeyRecover did not verify a known small key", d)
				}
				if got := rc.rederive(priv); !bytes.Equal(got, pub) {
					t.Fatalf("d=%s: recovered priv %x reproduces %x, want the stored pubkey %x", d, priv, got, pub)
				}
			}
		})
	}
}

func TestSmallPrivatekeyProbeMatchesRealFilter(t *testing.T) {
	const maxBits = 12
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	probeFn := smallnonce.PubkeyProbeKeyFunc()

	for _, rc := range roundtripCases() {
		rc := rc
		t.Run(rc.name, func(t *testing.T) {
			f, err := smallbloom.Open(smallbloom.Params{
				Curve: int16(rc.curve), MaxBits: maxBits, FP: 1e-6,
				Path: filepath.Join(t.TempDir(), "bloom.dat"),
			}, log)
			if err != nil {
				t.Fatalf("Open: %v", err)
			}
			defer f.Close()

			for _, k := range []int64{1, 2, 7} {
				if !f.MayContain(rc.entry(big.NewInt(k))) {
					t.Fatalf("k=%d: entry() is absent from the real filter — oracle disagrees with the build path", k)
				}
			}

			ds := []*big.Int{big.NewInt(1), big.NewInt(2), big.NewInt(7), new(big.Int).Sub(rc.order, big.NewInt(7))}
			for _, d := range ds {
				probeKey, err := probeFn(rc.curve, rc.algo, rc.pubkey(d))
				if err != nil {
					t.Fatalf("d=%s: PubkeyProbeKey: %v", d, err)
				}
				if !f.MayContainTwoSided(probeKey) {
					t.Fatalf("d=%s: real filter two-sided probe missed a known small key", d)
				}
			}
		})
	}
}
