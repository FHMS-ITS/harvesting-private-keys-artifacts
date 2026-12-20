// Patch added by the biased-nonces project, atop pristine zmap/dns
// v1.1.68. See extractors/dnssec/PATCHES.md for the full diff
// and the rationale. This file is NOT part of upstream zmap/dns.
//
// It supplies the EdDSA (Ed25519, Ed448) surface the SigSink seam needs:
// the signing challenge e = H(R_enc‖A_enc‖M) mod L, the bn wire encoding
// of a signature buffer (ADR 0037), and an Ed448 public-key decode +
// verify (Go has no stdlib Ed448, so this wraps cloudflare/circl). The
// challenge and encoding mirror rust/crates/curve-ops/src/eddsa.rs and
// internal/eddsa/eddsa.go byte-for-byte; the three must stay in lockstep.

package dns

import (
	"crypto/sha512"
	"fmt"
	"math/big"

	"github.com/cloudflare/circl/sign/ed448"
	"golang.org/x/crypto/sha3"
)

// EdDSA base-point orders L (RFC 8032). Same constants as
// internal/eddsa/eddsa.go.
var (
	// eddsaL25519 = 2^252 + 27742317777372353535851937790883648493.
	eddsaL25519 = eddsaMustHex("1000000000000000000000000000000014DEF9DEA2F79CD65812631A5CF5D3ED")
	// eddsaL448 = 2^446 - 13818066809895115352007386748515426880336692474882178609894547503885.
	eddsaL448 = eddsaMustHex(
		"3FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF7CCA23E9C44EDB49AED63690216CC2728DC58F552378C292AB5844F3")
)

func eddsaMustHex(s string) *big.Int {
	n, ok := new(big.Int).SetString(s, 16)
	if !ok {
		panic("dns: static EdDSA order is not valid hex: " + s)
	}
	return n
}

// eddsaEncodingLen returns the RFC 8032 point/scalar encoding width in
// bytes for an EdDSA DNSSEC algorithm: 32 for Ed25519, 57 for Ed448.
func eddsaEncodingLen(alg uint8) (int, error) {
	switch alg {
	case ED25519:
		return 32, nil
	case ED448:
		return 57, nil
	default:
		return 0, fmt.Errorf("eddsaEncodingLen: alg %d is not an EdDSA algorithm", alg)
	}
}

// eddsaChallenge computes the EdDSA signing challenge
// e = H(R_enc ‖ A_enc ‖ M) mod L as an integer in [0, L), per RFC 8032 /
// ADR 0037. For Ed25519, H is SHA-512 (PureEdDSA — no domain prefix);
// for Ed448, H is SHAKE256 with a 114-byte output over dom4 ‖ R_enc ‖
// A_enc ‖ M, where dom4 = "SigEd448" ‖ 0x00 ‖ 0x00 (phflag 0, empty
// context). In both cases the hash output is interpreted little-endian
// and reduced mod L. Mirrors curve-ops::eddsa::challenge.
func eddsaChallenge(alg uint8, rEnc, aEnc, m []byte) (*big.Int, error) {
	switch alg {
	case ED25519:
		h := sha512.New()
		h.Write(rEnc)
		h.Write(aEnc)
		h.Write(m)
		return eddsaReduceLE(h.Sum(nil), eddsaL25519), nil
	case ED448:
		x := sha3.NewShake256()
		x.Write([]byte("SigEd448"))
		x.Write([]byte{0x00, 0x00}) // phflag = 0, context length = 0
		x.Write(rEnc)
		x.Write(aEnc)
		x.Write(m)
		out := make([]byte, 114)
		if _, err := x.Read(out); err != nil {
			return nil, fmt.Errorf("eddsaChallenge: shake256 read: %w", err)
		}
		return eddsaReduceLE(out, eddsaL448), nil
	default:
		return nil, fmt.Errorf("eddsaChallenge: alg %d is not an EdDSA algorithm", alg)
	}
}

// eddsaDroppedPrefixNonce computes the k=h "dropped-prefix" nonce candidate:
// the nonce a broken signer would use if it derived its per-signature nonce by
// hashing the message M ALONE, instead of RFC 8032's H(secret_prefix ‖ …).
// A correct Ed25519 signer computes r = SHA512(prefix ‖ M) mod L; dropping the
// secret prefix collapses to SHA512(M) mod L — the k=h footgun the trivial-nonce
// check screens for. Returned big-endian at the encoding width (32 / 57), the
// wire form of Signature.eddsa_nonce_hash.
//
// Ed25519: SHA512(M) mod L25519.
// Ed448:   SHAKE256(M, 114) mod L448 — M hashed ALONE with NO dom4 prefix.
// The Ed448 form deliberately mirrors the Ed25519 SHA512(M) structure (hash of
// the message only) rather than the RFC 8032 dom4-framed nonce derivation
// (biased-nonces decision 2026-08-15): it is a screening probe, and recovery is
// verify-gated downstream, so a mis-modelled candidate yields false negatives
// only, never a false key. Reduction is little-endian mod L, matching
// eddsaChallenge and curve25519-dalek's wide reduction.
func eddsaDroppedPrefixNonce(alg uint8, m []byte) ([]byte, error) {
	switch alg {
	case ED25519:
		digest := sha512.Sum512(m)
		n := eddsaReduceLE(digest[:], eddsaL25519)
		out := make([]byte, 32)
		n.FillBytes(out)
		return out, nil
	case ED448:
		x := sha3.NewShake256()
		x.Write(m)
		buf := make([]byte, 114)
		if _, err := x.Read(buf); err != nil {
			return nil, fmt.Errorf("eddsaDroppedPrefixNonce: shake256 read: %w", err)
		}
		n := eddsaReduceLE(buf, eddsaL448)
		out := make([]byte, 57)
		n.FillBytes(out)
		return out, nil
	default:
		return nil, fmt.Errorf("eddsaDroppedPrefixNonce: alg %d is not an EdDSA algorithm", alg)
	}
}

// eddsaReduceLE interprets le as a little-endian unsigned integer (RFC
// 8032 hash-to-scalar) and returns it reduced mod l.
func eddsaReduceLE(le []byte, l *big.Int) *big.Int {
	be := make([]byte, len(le))
	for i, b := range le {
		be[len(le)-1-i] = b
	}
	n := new(big.Int).SetBytes(be)
	return n.Mod(n, l)
}

// eddsaSigWire converts a raw EdDSA RRSIG signature buffer into the bn
// wire encoding (ADR 0037), all fixed-width at the curve's encoding
// length W (32 / 57):
//   - rEnc: the nonce point R_enc, the raw RFC 8032 bytes verbatim;
//   - sBE:  the scalar s, byte-reversed from RFC 8032 little-endian into
//     the big-endian store convention;
//   - eBE:  the challenge e = H(R_enc‖A_enc‖M) mod L, big-endian.
//
// aEnc is the raw DNSKEY public key A_enc; m is the signed message
// (signeddata‖wire), the exact bytes the verifier consumes — so the
// emitted e is computed over identically the message that verified.
func eddsaSigWire(alg uint8, sigbuf, aEnc, m []byte) (rEnc, sBE, eBE []byte, err error) {
	w, err := eddsaEncodingLen(alg)
	if err != nil {
		return nil, nil, nil, err
	}
	if len(sigbuf) != 2*w {
		return nil, nil, nil, fmt.Errorf("eddsaSigWire: signature length = %d, want %d for alg %d", len(sigbuf), 2*w, alg)
	}
	if len(aEnc) != w {
		return nil, nil, nil, fmt.Errorf("eddsaSigWire: pubkey length = %d, want %d for alg %d", len(aEnc), w, alg)
	}

	rEnc = make([]byte, w)
	copy(rEnc, sigbuf[:w])

	// RFC 8032 s is little-endian; the bn store convention is big-endian.
	sBE = make([]byte, w)
	for i := 0; i < w; i++ {
		sBE[i] = sigbuf[2*w-1-i]
	}

	e, err := eddsaChallenge(alg, rEnc, aEnc, m)
	if err != nil {
		return nil, nil, nil, err
	}
	// e < L < 2^(8·W), so it always fits in W bytes; FillBytes left-pads.
	eBE = make([]byte, w)
	e.FillBytes(eBE)
	return rEnc, sBE, eBE, nil
}

// publicKeyED448 returns the raw 57-byte Ed448 public key (A_enc) from
// the DNSKEY record, or nil if the base64 is invalid or the length is
// wrong. RFC 8080: the DNSKEY public-key field is the RFC 8032 encoded
// point verbatim, no transformation. Mirrors publicKeyED25519.
func (k *DNSKEY) publicKeyED448() ed448.PublicKey {
	keybuf, err := fromBase64([]byte(k.PublicKey))
	if err != nil {
		return nil
	}
	if len(keybuf) != ed448.PublicKeySize {
		return nil
	}
	return keybuf
}

// verifyED448 reports whether sig is a valid pure-Ed448 signature over m
// under pub (empty context, per RFC 8080). Wraps circl's ed448 so the
// dependency stays in this patch file, paralleling the stdlib ed25519
// call in the ED25519 verify arm.
func verifyED448(pub ed448.PublicKey, m, sig []byte) bool {
	return ed448.Verify(pub, m, sig, "")
}
