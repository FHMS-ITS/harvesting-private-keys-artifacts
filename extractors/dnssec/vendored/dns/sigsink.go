// Patch added by the biased-nonces project, atop pristine zmap/dns
// v1.1.68. See extractors/dnssec/PATCHES.md for the full diff
// and the rationale. This file is NOT part of upstream zmap/dns.

package dns

// SigResult is the per-RRSIG event the biased-nonce extractor consumes
// via SigSink. The fields are exactly what the extractor needs to build a
// Bundle: the DNSKEY's owner name (the zone), the DNSKEY's flags (256 =
// ZSK, 257 = KSK+SEP), the DNSSEC algorithm number (13/14 ECDSA, 15/16
// EdDSA) that the consumer branches on, the base64-encoded public key as
// RFC 6605/8080 specifies (raw X||Y for ECDSA, the RFC 8032 encoded point
// A_enc for EdDSA), the curve/algorithm display name, and the signature
// fields R, S, Hash.
//
// The per-algorithm meaning of R/S/Hash matches the bn proto Signature
// (ADR 0037), already encoded for the wire:
//   - ECDSA: R, S are the signature halves; Hash is the message digest.
//   - EdDSA: R is the raw R_enc nonce point; S is the scalar s (big-endian);
//     Hash is the challenge e = H(R_enc‖A_enc‖M) mod L (big-endian).
type SigResult struct {
	Name      string
	KeyType   uint16
	Algo      uint8
	PublicKey string
	Curve     string
	R, S      []byte
	Hash      []byte
	// NonceHash is the EdDSA k=h "dropped-prefix" nonce candidate (the wire
	// eddsa_nonce_hash: SHA512(M) mod L for Ed25519, SHAKE256(M,114) mod L for
	// Ed448 — see eddsaDroppedPrefixNonce), big-endian at the encoding width.
	// Set only on the EdDSA arm; nil for ECDSA (which uses Hash as its own
	// candidate). The consumer maps it to Signature.eddsa_nonce_hash.
	NonceHash []byte
	// M is the raw signed message (signeddata‖wire) the challenge e and the
	// dropped-prefix NonceHash were both computed over — the exact bytes the
	// verifier consumed. The consumer persists it as Signature.metadata["m"] =
	// hex(M) so the k=h candidate is backfillable and independently auditable
	// (ADR 0044). Set only on the EdDSA arm; nil for ECDSA.
	M []byte
}

// SigSink, when non-nil, receives one SigResult per ECDSA/EdDSA RRSIG.Verify
// call that reaches the pre-verify emit point. A nil sink is treated as a no-op
// so any standalone use of the library is unaffected. Assigned exactly once at
// extractor startup, before any goroutine that might call Verify is spawned;
// concurrent reassignment is unsupported. This is the many-producer/one-drain
// fan-in path (the dnssec crawler).
//
// For a reentrant, global-free alternative that returns the SigResult directly
// — so many goroutines can verify concurrently without a shared channel — use
// RRSIG.VerifyCollect instead of assigning SigSink (the parallel OpenINTEL
// extractor does). The two must not share a process: VerifyCollect ignores
// SigSink, and a live SigSink consumer alongside it would receive nothing from
// VerifyCollect callers.
var SigSink chan<- SigResult
