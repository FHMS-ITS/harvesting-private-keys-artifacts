package recover

import (
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"math/big"
	"strings"
	"testing"

	"bn/internal/curve"
	"bn/internal/eddsa"
)

func TestRecoveryMatrixCoversEveryCell(t *testing.T) {
	algos := []struct {
		name    string
		schnorr bool
	}{{"ecdsa", false}, {"schnorr", true}}
	methods := []string{"k==d", "dup-nonce", "k==h", "k==qx", "k==qy"}

	var failures []string
	seed := uint64(20000)
	for _, c := range curve.All {
		for _, a := range algos {
			for _, method := range methods {
				base := seed
				seed += 10
				got, want, err := recoverMatrixCell(c, a.schnorr, method, base)
				switch {
				case err != nil:
					failures = append(failures, fmt.Sprintf("%d %s %s: error %v", c, a.name, method, err))
				case !bytesEqual(got, want):
					failures = append(failures, fmt.Sprintf("%d %s %s: recovered %x, want %x", c, a.name, method, got, want))
				}
			}
		}
	}
	for _, c := range eddsa.All {
		for _, method := range methods {
			base := seed
			seed += 10
			got, want, err := recoverMatrixCellEdDSA(c, method, base)
			switch {
			case err != nil:
				failures = append(failures, fmt.Sprintf("%d eddsa %s: error %v", c, method, err))
			case !bytesEqual(got, want):
				failures = append(failures, fmt.Sprintf("%d eddsa %s: recovered %x, want %x", c, method, got, want))
			}
		}
	}
	if len(failures) > 0 {
		t.Fatalf("%d of 80 recovery cells failed:\n  %s", len(failures), strings.Join(failures, "\n  "))
	}
}

func recoverMatrixCellEdDSA(c eddsa.Curve, method string, seed uint64) (got, want []byte, err error) {
	a := eddsaScalar(c, seed)
	want = make([]byte, c.EncodingLen())
	a.FillBytes(want)
	pub := c.ScalarMulBaseEncoded(a)
	switch method {
	case "k==d":
		e := eddsaScalar(c, seed+1)
		rEnc, s := signEdDSA(c, a, a, e)
		got, _, err = RecoverKEqualsDEdDSA(c, pub, Sig{R: rEnc, S: s, MsgHash: e})
	case "dup-nonce":
		k := eddsaScalar(c, seed+2)
		e1, e2 := eddsaScalar(c, seed+3), eddsaScalar(c, seed+4)
		r1, s1 := signEdDSA(c, a, k, e1)
		r2, s2 := signEdDSA(c, a, k, e2)
		got, _, err = RecoverDupNonceEdDSA(c, pub,
			Sig{R: r1, S: s1, MsgHash: e1}, Sig{R: r2, S: s2, MsgHash: e2})
	case "k==h":
		cand := eddsaScalar(c, seed+1)
		e := eddsaScalar(c, seed+2)
		rEnc, s := signEdDSA(c, a, cand, e)
		got, _, err = RecoverHEqualsDEdDSA(c, pub, Sig{R: rEnc, S: s, MsgHash: e}, cand)
	case "k==qx":
		e := eddsaScalar(c, seed+1)
		qx, _, derr := c.PubkeyAffine(pub)
		if derr != nil {
			return nil, nil, derr
		}
		rEnc, s := signEdDSA(c, a, qx, e)
		got, _, err = RecoverKEqualsQxEdDSA(c, pub, Sig{R: rEnc, S: s, MsgHash: e})
	case "k==qy":
		e := eddsaScalar(c, seed+1)
		_, qy, derr := c.PubkeyAffine(pub)
		if derr != nil {
			return nil, nil, derr
		}
		rEnc, s := signEdDSA(c, a, qy, e)
		got, _, err = RecoverKEqualsQyEdDSA(c, pub, Sig{R: rEnc, S: s, MsgHash: e})
	default:
		return nil, nil, fmt.Errorf("unknown method %q", method)
	}
	return got, want, err
}

func eddsaScalar(c eddsa.Curve, seed uint64) *big.Int {
	var buf [8]byte
	binary.BigEndian.PutUint64(buf[:], seed)
	digest := sha256.Sum256(buf[:])
	raw := new(big.Int).SetBytes(digest[:])
	n := c.Order()
	nMinus1 := new(big.Int).Sub(n, big.NewInt(1))
	raw.Mod(raw, nMinus1)
	raw.Add(raw, big.NewInt(1))
	return raw
}

func signEdDSA(c eddsa.Curve, a, k, e *big.Int) (rEnc, s *big.Int) {
	n := c.Order()
	rEnc = new(big.Int).SetBytes(c.ScalarMulBaseEncoded(k))
	s = new(big.Int).Mul(e, a)
	s.Add(s, k)
	s.Mod(s, n)
	return rEnc, s
}

func recoverMatrixCell(c curve.Curve, schnorr bool, method string, seed uint64) (got, want []byte, err error) {
	d := testScalar(c, seed)
	fw := c.FieldBytes()
	if schnorr {
		dCanon, _ := c.EvenYCanonical(d)
		want = make([]byte, fw)
		dCanon.FillBytes(want)
		pub := pubkeySchnorr(c, d)
		switch method {
		case "k==d":
			m := testScalar(c, seed+1)
			r, s := signSchnorr(c, d, d, m)
			got, _, err = RecoverKEqualsDSchnorr(c, pub, Sig{R: r, S: s, MsgHash: m}, true)
		case "dup-nonce":
			k := testScalar(c, seed+2)
			m1, m2 := testScalar(c, seed+3), testScalar(c, seed+4)
			r1, s1 := signSchnorr(c, d, k, m1)
			r2, s2 := signSchnorr(c, d, k, m2)
			got, _, err = RecoverDupNonceSchnorr(c, pub,
				Sig{R: r1, S: s1, MsgHash: m1}, Sig{R: r2, S: s2, MsgHash: m2}, true)
		case "k==h":
			m := testScalar(c, seed+1)
			r, s := signSchnorr(c, d, m, m)
			got, _, err = RecoverHEqualsDSchnorr(c, pub, Sig{R: r, S: s, MsgHash: m}, true)
		case "k==qx":
			m := testScalar(c, seed+1)
			qx := new(big.Int).SetBytes(pub)
			r, s := signSchnorr(c, d, qx, m)
			got, _, err = RecoverKEqualsQxSchnorr(c, pub, Sig{R: r, S: s, MsgHash: m}, true)
		case "k==qy":
			m := testScalar(c, seed+1)
			comp := append([]byte{0x02}, pub...)
			q, derr := c.SEC1Decompress(comp)
			if derr != nil {
				return nil, nil, derr
			}
			r, s := signSchnorr(c, d, q.Y, m)
			got, _, err = RecoverKEqualsQySchnorr(c, pub, Sig{R: r, S: s, MsgHash: m}, true)
		default:
			return nil, nil, fmt.Errorf("unknown method %q", method)
		}
		return got, want, err
	}

	want = make([]byte, fw)
	d.FillBytes(want)
	pub := pubkey(c, d)
	switch method {
	case "k==d":
		m := testScalar(c, seed+1)
		r, s := sign(c, d, d, m)
		got, _, err = RecoverKEqualsD(c, pub, Sig{R: r, S: s, MsgHash: m})
	case "dup-nonce":
		k := testScalar(c, seed+2)
		m1, m2 := testScalar(c, seed+3), testScalar(c, seed+4)
		r1, s1 := sign(c, d, k, m1)
		r2, s2 := sign(c, d, k, m2)
		got, _, err = RecoverDupNonce(c, pub,
			Sig{R: r1, S: s1, MsgHash: m1}, Sig{R: r2, S: s2, MsgHash: m2}, false)
	case "k==h":
		m := testScalar(c, seed+1)
		r, s := sign(c, d, m, m)
		got, _, err = RecoverHEqualsD(c, pub, Sig{R: r, S: s, MsgHash: m})
	case "k==qx":
		m := testScalar(c, seed+1)
		qx := new(big.Int).Mod(c.ScalarMulGenerator(d).X, c.Order())
		r, s := sign(c, d, qx, m)
		got, _, err = RecoverKEqualsQx(c, pub, Sig{R: r, S: s, MsgHash: m})
	case "k==qy":
		m := testScalar(c, seed+1)
		qy := new(big.Int).Mod(c.ScalarMulGenerator(d).Y, c.Order())
		r, s := sign(c, d, qy, m)
		got, _, err = RecoverKEqualsQy(c, pub, Sig{R: r, S: s, MsgHash: m})
	default:
		return nil, nil, fmt.Errorf("unknown method %q", method)
	}
	return got, want, err
}
