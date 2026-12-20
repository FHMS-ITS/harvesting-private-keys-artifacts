# Vendored DNSSEC patches

The DNSSEC extractor needs to plug into points inside two libraries that
can't be reached from outside their respective packages. We carry
patched, vendored copies of both libraries under `vendored/` so the
artifact is fully self-contained — no `replace` directive points outside
this repo.

## Upstream pins

| Vendored path | Upstream repo                    | Pinned to | Commit                                     |
|---------------|----------------------------------|-----------|--------------------------------------------|
| `vendored/dns/`  | https://github.com/zmap/dns   | `v1.1.68` | `b1179840313b2cd86545f61ad3c184144e02d2b1` |
| `vendored/zdns/` | https://github.com/zmap/zdns  | `v2.0.4`  | `1af44d9358f884247e83dc15b5e31a693d1bc764` |

To reproduce the vendored trees:

```bash
git clone --depth 1 --branch v1.1.68 https://github.com/zmap/dns vendored/dns
git clone --depth 1 --branch v2.0.4  https://github.com/zmap/zdns vendored/zdns
rm -rf vendored/dns/.git vendored/zdns/.git
# Then apply the diff below.
```

## Patches

Files change against pristine upstream in two libraries; every change is
annotated in-file with a `biased-nonces patch:` marker. The `vendored/dns`
changes cover both the original ECDSA seam and the EdDSA (Ed25519/Ed448)
extension.

### `vendored/dns/sigsink.go` — new file

Introduces a typed signal-collection seam used by `RRSIG.Verify` (see
the next patches). A `nil` sink no-ops, so any standalone use of the lib
is unaffected. The `Algo` field (DNSSEC algorithm number 13/14/15/16)
lets the consumer dispatch ECDSA vs EdDSA; for EdDSA, `R`/`S`/`Hash`
carry the bn wire encoding of `R_enc` / `s` / the challenge `e` rather than ECDSA's R/S/digest.

`SigSink` is the many-producer/one-drain fan-in path (the dnssec crawler
assigns it and drains it from one goroutine). For a **reentrant,
global-free** alternative that returns the `SigResult` directly — so
many goroutines can verify concurrently without a shared channel — the
parallel OpenINTEL extractor calls `RRSIG.VerifyCollect` and never
assigns `SigSink`. See the next patch.

```go
package dns

type SigResult struct {
    Name      string
    KeyType   uint16
    Algo      uint8
    PublicKey string
    Curve     string
    R, S      []byte
    Hash      []byte
    NonceHash []byte // EdDSA k=h candidate (eddsa_nonce_hash); nil for ECDSA
    M         []byte // EdDSA signed message (→ Signature.metadata["m"]); nil for ECDSA
}

var SigSink chan<- SigResult
```

### `vendored/dns/dnssec.go` — reentrant emit seam (`Verify` / `VerifyCollect` / internal `verify`)

The original patch pushed directly onto the process-global `SigSink`
inside `RRSIG.Verify`. To let the OpenINTEL extractor verify on many
goroutines at once, the crypto body is factored into an internal
`verify(k, rrset, emit func(SigResult)) error` that calls `emit` (when
non-nil) at the pre-verify emit point, with two thin public entry points
on top:

```go
// Original behaviour, byte-for-byte: emit fires iff SigSink != nil.
func (rr *RRSIG) Verify(k *DNSKEY, rrset []RR) error {
    if SigSink != nil {
        return rr.verify(k, rrset, func(sr SigResult) { SigSink <- sr })
    }
    return rr.verify(k, rrset, nil)
}

// Reentrant: returns the SigResult instead of using the global. got
// reports whether an emit fired; keep the result iff err == nil && got.
func (rr *RRSIG) VerifyCollect(k *DNSKEY, rrset []RR) (SigResult, bool, error) {
    var sr SigResult
    var got bool
    err := rr.verify(k, rrset, func(r SigResult) { sr = r; got = true })
    return sr, got, err
}
```

The guard-dispatch in `Verify` is load-bearing: it keeps `emit == nil`
exactly when `SigSink == nil`, so the EdDSA arm's `eddsaSigWire` encoding
(which runs only inside `if emit != nil` and can return an error) fires
on precisely the same inputs as before. A single always-non-nil closure
would run `eddsaSigWire` on the nil-sink path and change the pristine
standalone error (`ErrSig`) — the reason `Verify` branches on the sink
rather than always wrapping it.

The ECDSA (and EdDSA) arms emit *before* the final crypto check — placement
is deliberate: any signature whose DNSKEY/algo pairing reached this point
already passed the RFC 4034 cryptographic-context checks, and the extractor
wants every attributable signature regardless of the final verdict (it keeps
only the verified ones via `got && err == nil`).

```diff
@@ case ECDSAP256SHA256, ECDSAP384SHA384:
        h.Write(signeddata)
        h.Write(wire)
+       // biased-nonces patch: emit BEFORE the verify check so a consumer
+       // sees every signature whose pubkey/algo pairing got this far. A nil
+       // emit no-ops, leaving the standalone lib path unchanged. See
+       // vendored/dns/sigsink.go.
+       if emit != nil {
+           digest := h.Sum(nil)
+           emit(SigResult{
+               Name:      k.Header().Name,
+               KeyType:   k.Flags,
+               Algo:      rr.Algorithm,
+               PublicKey: k.PublicKey,
+               Curve:     pubkey.Curve.Params().Name,
+               R:         sigbuf[:len(sigbuf)/2],
+               S:         sigbuf[len(sigbuf)/2:],
+               Hash:      digest,
+           })
+       }
        if ecdsa.Verify(pubkey, h.Sum(nil), r, s) {
            return nil
        }
```

### `vendored/dns/eddsa.go` — new file (EdDSA challenge + encoding + Ed448 verify)

EdDSA support (RFC 8080). The challenge `e =
H(R_enc‖A_enc‖M) mod L` and the bn wire encoding (`R_enc` raw, `s` and
`e` byte-reversed from RFC 8032 little-endian to the big-endian store
convention) live in `eddsaSigWire`/`eddsaChallenge`. For Ed25519, `H` is
SHA-512 (PureEdDSA); for Ed448, `H` is SHAKE256 over `dom4 ‖ R_enc ‖
A_enc ‖ M` with `dom4 = "SigEd448" ‖ 0x00 ‖ 0x00`. Go has no stdlib
Ed448, so the key decode + verify wrap `cloudflare/circl` (`publicKeyED448`,
`verifyED448`); Ed25519 stays on `crypto/ed25519`. The challenge/encoding
mirror `curve-ops::eddsa` and `internal/eddsa` byte-for-byte — the three
must stay in lockstep.

`eddsaDroppedPrefixNonce(alg, m)` computes the k=h *dropped-prefix* nonce
candidate carried on `SigResult.NonceHash` (→ `Signature.eddsa_nonce_hash`,
required by the ingest validator for every EdDSA signature): the nonce a signer
that hashes the message **alone** — omitting the RFC 8032 secret prefix — would
use. Ed25519 = `SHA512(M) mod L`; Ed448 = `SHAKE256(M, 114) mod L` — **M alone,
no dom4**, the deliberate structural mirror of the Ed25519 candidate (a
biased-nonces decision, unlike `eddsaChallenge`, which does carry dom4).
Returned big-endian at the encoding width, reduced little-endian mod L to match
`eddsaChallenge`. Computed in the same `emit` arm over the same `M` that
verified. A mis-modelled candidate can only cause a false negative — downstream
recovery is verify-gated.

### `vendored/dns/dnssec.go` — EdDSA in `AlgorithmToHash` + `RRSIG.Verify`

Two changes. (1) Add `ED448: 0` to `AlgorithmToHash` so `hashFromAlgorithm`
admits it (it does its own hashing, like ED25519 — without this, Verify
returns `ErrAlg` before the switch). (2) Replace the verify-only `ED25519`
case with a combined `ED25519, ED448` case that emits the bn-wire-encoded
signature via `emit` (mirroring the ECDSA arm; `emit` is the reentrant
seam above, wired to `SigSink` by `Verify` or to a local closure by
`VerifyCollect`) and then verifies — via `crypto/ed25519` for Ed25519,
`verifyED448` (circl) for Ed448. `eddsaSigWire` runs only when `emit`
is non-nil, and can propagate an encoding error out of `verify`. The
challenge `e` is computed over the same `M = signeddata‖wire` the verifier
consumes, so the emitted `e` matches what verified.

```diff
@@ var AlgorithmToHash = map[uint8]crypto.Hash{
        RSASHA512:        crypto.SHA512,
        ED25519:          0,
+       ED448:            0, // biased-nonces patch: EdDSA does its own hashing
 }
@@ func (rr *RRSIG) Verify(...) error {
-   case ED25519:
-       pubkey := k.publicKeyED25519()
-       if pubkey == nil {
-           return ErrKey
-       }
-       if ed25519.Verify(pubkey, append(signeddata, wire...), sigbuf) {
-           return nil
-       }
-       return ErrSig
+   case ED25519, ED448:
+       // biased-nonces patch: EdDSA (RFC 8080). Build M = signeddata‖wire,
+       // emit the bn-wire-encoded signature on SigSink before verify, then
+       // verify (ed25519 stdlib / circl ed448). See eddsa.go.
+       ... (see eddsa.go + the ED25519,ED448 case in dnssec.go)
```

### `vendored/dns/go.mod` — circl + x/crypto

Add `github.com/cloudflare/circl v1.6.3` (Ed448 verify) and
`golang.org/x/crypto v0.40.0` (SHAKE256 via `x/crypto/sha3`). The `go`
directive stays `1.23.0` on purpose: `x/crypto/sha3` avoids needing
stdlib `crypto/sha3` (Go 1.24), and keeping the directive below 1.24
avoids tripping the Go-1.24 `rsa1024min` default in unrelated upstream
tests (`TestSIG0` generates 512-bit RSA keys). The test-only
`filippo.io/edwards25519` is pinned to v1.1.0 for the same reason (v1.2.0
declares `go 1.24`).

### `vendored/zdns/src/zdns/dnssec.go` — always validate Extra and Ns

Upstream guards `validateSection(v.msg.Extra, …)` and `validateSection(v.msg.Ns, …)`
behind `!v.msg.Authoritative` because validating authoritative-side
records can trigger circular lookups in some edge cases. For signature
collection that gap silently drops RRSIGs we want. Drop the guard.

```diff
        // Validate the answer section
        sectionRes, trace = v.validateSection(v.msg.Answer, depth, trace)
        result.Answers = sectionRes

-       // If the message is authoritative, we drop the additional and authoritative sections
-       // in Resolver.iterativeLookup, hence no need to validate them here. Validating them
-       // causes circular lookups in some cases and can confuse the user.
-       if !v.msg.Authoritative {
-           // Validate the additional section
-           sectionRes, trace = v.validateSection(v.msg.Extra, depth, trace)
-           result.Additionals = sectionRes
-
-           // Validate the authoritative section
-           sectionRes, trace = v.validateSection(v.msg.Ns, depth, trace)
-           result.Authorities = sectionRes
-       }
+       // biased-nonces patch: always validate the additional and
+       // authoritative sections so every ECDSA RRSIG inside them
+       // flows through dns.RRSIG.Verify and hence dns.SigSink, even
+       // on authoritative answers. Upstream skips them as a side-
+       // stepping of circular-lookup edge cases; for signature
+       // collection that gap drops real signatures on the floor.
+       // Validate the additional section
+       sectionRes, trace = v.validateSection(v.msg.Extra, depth, trace)
+       result.Additionals = sectionRes
+
+       // Validate the authoritative section
+       sectionRes, trace = v.validateSection(v.msg.Ns, depth, trace)
+       result.Authorities = sectionRes
```

### `vendored/zdns/src/zdns/lookup.go` — DNSSEC-validate on NXDOMAIN

Upstream only runs DNSSEC validation when the response carries
`StatusNoError`. NXDOMAIN responses also carry NSEC/NSEC3 RRSIGs that
the extractor wants — widen the predicate.

```diff
-   if status == StatusNoError && result != nil {
+   // biased-nonces patch: widen DNSSEC validation to also run on
+   // NXDOMAIN responses so RRSIGs over NSEC/NSEC3 records flow
+   // through dns.RRSIG.Verify and reach dns.SigSink. Upstream only
+   // validates on StatusNoError; for signature collection that
+   // drops the negative-response signatures entirely.
+   if (status == StatusNoError || status == StatusNXDomain) && result != nil {
        if r.shouldValidateDNSSEC {
            result.DNSSECResult, trace = r.validator.validate(layer, rawResp, nameServer, depth+2, trace)
```

## Verifying the patch in isolation

After applying the patches and stripping `.git`, both modules build
clean against their own `go.mod`:

```bash
cd extractors/dnssec/vendored/dns  && go build ./...
cd extractors/dnssec/vendored/zdns && go build ./src/zdns
```

The crawler's `go.mod` brings them in via `replace` directives:

```go
replace github.com/zmap/dns      => ../vendored/dns
replace github.com/zmap/zdns/v2  => ../vendored/zdns
```

A `replace` directive replaces a whole module, so we genuinely need the
full upstream trees vendored — there is no Go-module-level way to
override just the patched files.
