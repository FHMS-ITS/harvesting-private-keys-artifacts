# Mathematical facts

> **Scope — math only.** This file holds *only* the mathematics the project rests
> on: the curve/group structure, the signature and recovery equations, and the HNP
> reduction / lattice. It is **not** the place for implementation details,
> computation-cost or throughput reasoning, historical or status notes, or any other
> non-mathematical prose — those live in the code, [CONTEXT.md](CONTEXT.md) (terms),
> or `docs/`. **Two provenance conventions are allowed and expected:** each
> fact's `**Test:**` line pinning it to the test(s) that enforce it, and terse
> code-location citations (file paths, type/function names) saying *where* a fact lives.
> Those are pointers, not explanations — they must never grow into prose about how the
> code works. If a sentence is neither a mathematical fact nor such a pointer, it does
> not belong here.
>
> Facts the code **relies on** — not a textbook. If a fact here surprises
> you, the fact is right and your intuition is the thing to check. Companion
> to [CONTEXT.md](CONTEXT.md) (the glossary of *terms*). Curve constants are
> stated structurally — the authoritative hex lives in the curve registry
> ([rust/crates/curve-ops/src/lib.rs](rust/crates/curve-ops/src/lib.rs)).
>
> **Every fact carries a `**Test:**` line** pinning it to the *actual*
> code/parameters. The structural curve/HNP facts have `fact_*` tests looping
> over `Curve::ALL`, so a violating curve breaks the build. If you change a
> fact, change its test — and never change a fact without explicit
> instruction.

## Notation

| Symbol | Meaning | Modulus / range |
|--------|---------|-----------------|
| `p` | **field prime** — coordinate modulus of the curve | coordinates ∈ `[0, p)` |
| `n` | **group order** — order of the generator `G`; **prime** | scalars ∈ `[0, n)` |
| `G` | generator (base point) of the order-`n` subgroup | a curve point |
| `d` | private key (the [[α]] the attack recovers) | scalar, `[1, n)` |
| `k` | per-signature [[nonce]] | scalar, `[1, n)` |
| `α` | hidden number in the [[HNP instance]]; `α = d` by construction | scalar |
| `r` | ECDSA: `(k·G).x mod n`. Schnorr: field x-coord `< p` | see below |
| `s` | ECDSA/Schnorr signature scalar | scalar, `[1, n)` |
| `h` | the [[msg_hash]] integer entering the equation | see RFC 6979 below |
| `X` | [[bound]] on `\|kᵢ\|`, `= 2^klen` | — |
| `τ` | Kannan [[embedding factor]] | — |
| `klen` | `= nbits − bias_size` (number of unbiased bits in the nonce) | — |
| `nbits` | bit length of `n` (`= n.bits()`) | — |
| `m` | [[signature count]] (HNP samples is `m − 1` with eliminate-α) | — |
| `offset` | bit offset of the biased window (extended HNP) | `[0, klen]` |
| `pattern_len` | length of the [[shared pattern]] (analysis) | — |

## Group and field structure

Two curve **families**:

- **Short Weierstrass** `y² = x³ + a·x + b (mod p)` over 𝔽_p — the seven ECDSA/Schnorr
  curves secp256k1, secp256r1, secp384r1, secp521r1, brainpoolP256r1/384r1/512r1
  (`Curve::ALL`, [curve-ops/src/lib.rs](rust/crates/curve-ops/src/lib.rs)). The
  subsections from *`n` is prime* through *`p ≡ 3 (mod 4)`* are facts about **these seven**.
- **Twisted Edwards** — the two EdDSA curves edwards25519, edwards448 (`EddsaCurve::ALL`,
  [curve-ops/src/eddsa.rs](rust/crates/curve-ops/src/eddsa.rs)): EdDSA points are
  *encoded*, not `(x, y)`, and the scalar field has prime order `L`. See
  *Twisted-Edwards structure (EdDSA)* below.

### `n` is prime

The group order `n` (order of `G`) is **prime** for every supported curve.
*Why it's load-bearing:* every nonzero scalar is invertible mod `n`, so
`k⁻¹` and `s⁻¹` always exist. The code computes inverses by GCD-based inversion — the extended Euclidean algorithm
(`try_mod_inverse`, [curve-ops/src/lib.rs](rust/crates/curve-ops/src/lib.rs); Go's
`big.Int.ModInverse`) or crypto-bigint's `inv_odd_mod` for moduli up to 256 bits (`inv_mod`,
[hnp/src/lib.rs](rust/crates/hnp/src/lib.rs)) — which succeeds for every nonzero scalar
precisely because `n` is prime. The inverse is undefined only at
`s ≡ 0 (mod n)`.

**Test:** `fact_n_is_prime` (curve-ops/src/lib.rs) — primality of `order()`
for every `Curve::ALL`; the GCD-based inverse is exercised end-to-end by
`non_invertible_s_is_rejected` (curve-ops/tests/recover_nonce.rs).

### `n` and `p` are two different primes

`p` is the **field prime**: the modulus for point *coordinates*. Every `x`
and `y` (including `G.x`, `G.y`) is in `[0, p)`. `p` is the modulus of point
arithmetic.

`n` is the **group order**: the modulus for *scalars* — `d`, `k`, `s`, `α`.
All signing and recovery algebra is mod `n`.

> **Rule of thumb: a point coordinate is mod `p`; a secret/scalar is mod `n`.**

`n ≠ p` (both prime; for secp256k1 both ~256-bit, `n` a distinct prime just below `p`
— [curve-ops/src/lib.rs](rust/crates/curve-ops/src/lib.rs)).

**Test:** `fact_n_and_field_prime_are_distinct` and `fact_field_prime_is_prime`
(curve-ops/src/lib.rs) — `order() != params().p` and both prime, for every
`Curve::ALL`.

### Cofactor is 1 (Weierstrass)

All seven Weierstrass curves have cofactor `h = 1`, so `n = #E(𝔽_p)` and the order-`n`
subgroup is the whole curve — no small-subgroup concern. (**EdDSA differs**: cofactor
8/4, so `L < #E` — see *Twisted-Edwards structure*.)

**Test:** `fact_cofactor_is_one` (curve-ops/src/lib.rs) — proves `h = 1` without
point-counting: `n·G == ∞` plus Hasse forces `#E = n`; a cofactor-`h` curve fails it.

### Every Weierstrass curve here has `p ≡ 3 (mod 4)`

A property of these seven curves' parameters, not a theorem
([curve-ops/src/lib.rs](rust/crates/curve-ops/src/lib.rs)): the square root mod
`p` is then simply `a^((p+1)/4)`, the root that recovers a `y` from `x` in SEC1 point
decompression. (EdDSA is exempt — Curve25519's `p = 2²⁵⁵ − 19 ≡ 1 (mod 4)` — but the
twisted-Edwards curves need no such square root.)

**Test:** `fact_field_prime_congruent_3_mod_4` (curve-ops/src/lib.rs) — `params().p % 4
== 3` for every `Curve::ALL`; `mod_sqrt` via the SEC1 round-trip in
`all_curves_have_consistent_parameters`.

### Twisted-Edwards structure (EdDSA)

edwards25519 (Ed25519) and edwards448 (Ed448) have no field prime and no
short-Weierstrass equation in the recovery algebra: their points are compressed
encodings, and the only modulus is the prime subgroup order `L`.

- **Prime order `L`, not `n`.** `L` is the **prime** order of the base point `B` — the
  HNP modulus and scalar field `Z/LZ`; all EdDSA algebra is mod `L`, and the dup-nonce /
  k==d closed forms invert mod `L` (extended-Euclid `ModInverse`, sound because `L` is
  prime). `nbits = bitlen(L)` = **253** (Ed25519) / **446** (Ed448).
- **Cofactor 8 / 4, so `L ≠ #E`.** `L` is only the prime-order *subgroup* order; the
  full curve has `#E = h·L` with `h = 8` (Ed25519) / `4` (Ed448). The attack lives in the
  order-`L` subgroup so the cofactor never enters — but "cofactor 1 / `n = #E`" above is
  **false** for EdDSA.
- **Encoded points, not coordinates.** The nonce point rides the wire as `R_enc`, the
  RFC 8032 compressed encoding — 32 bytes (Ed25519) / 57 bytes (Ed448; a parity bit needs
  the extra byte, so it exceeds `bitlen(L)/8`). **No even-Y canonicalisation**: `A_enc` is
  a full encoded point, so the recovered `α = a` is unique (contrast Schnorr). Point
  negation flips only the encoded `x`-sign bit — a masked-`y` compare detects `{P, −P}`.
- **Challenge.** `e = H(R_enc ‖ A_enc ‖ M) mod L`, with `H` = SHA-512 (Ed25519) or
  SHAKE256 under the `dom4 = "SigEd448"‖0x00‖0x00` prefix (Ed448), read little-endian. In
  the HNP samples `e` enters as `msg_hash`.

**Test:** `orders_are_prime` (`L` prime over `EddsaCurve::ALL`),
`order_matches_backend_group_order` (`L·B == 0`), and `encoding_lengths_are_rfc8032`
(32/57) — curve-ops/src/eddsa.rs; the twisted-Edwards analogues of the Weierstrass
`fact_*` tests (which iterate `Curve::ALL` only).

### `r` per algorithm

- **ECDSA:** `r = (k·G).x mod n` — a coordinate reduced mod `n`, so `r ∈ [1, n)`,
  range-checked against `n`.
- **Schnorr:** the raw field x-coordinate `< p`, **not** reduced mod `n`, so it may
  exceed `n` ([curve-ops/src/lib.rs](rust/crates/curve-ops/src/lib.rs)). In
  recovery `r` enters **only** as input to the BIP340 challenge hash — never as a field
  element or to rebuild a point — and every candidate is verify-gated, so an out-of-field
  `r ≥ p` can only *fail* to recover, never mis-recover (a valid BIP340 `r` is always `< p`).
- **EdDSA:** `r = R_enc`, the full compressed nonce point (32/57 bytes) — not a scalar or
  coordinate in any `[1, n)`-style range, so no scalar range check applies.

**Test:** `out_of_range_scalars_are_rejected` (ECDSA `r ∉ [1,n)` rejected) and
`schnorr_does_not_range_check_r_against_n` (Schnorr accepts `r ≥ n`) —
curve-ops/tests/recover_nonce.rs.

## Signature & recovery equations

### ECDSA

```
r = (k·G).x mod n
s = k⁻¹·(h + r·d) mod n        ⇒   k = s⁻¹·(h + r·d) mod n
```

> **`h` is reduced, not truncated.** `h` is `bits2int(digest)` (leftmost `qlen = nbits`
> bits, RFC 6979 §2.3.2) reduced mod `n`; the reduction is a single `h % n`, never a
> truncation ([hnp/src/lib.rs](rust/crates/hnp/src/lib.rs)). The two maps
> diverge only when the digest is wider than the curve.

**Test:** `ecdsa_round_trip_secp256k1`, `ecdsa_round_trip_all_curves`, and
`parity_corpus_consistency` (curve-ops/tests/recover_nonce.rs) — the last pins
the no-truncation `h % n` contract via corpus rows with `h ≥ n` (brainpool).
`non_invertible_s_is_rejected` covers `s ≡ 0`.

### Schnorr

"Schnorr" is the general scheme `s = k + e·d`; **BIP340** is one profile of it
(`normalized = true` — even-Y `R`, x-only even-Y pubkey). Both profiles use the same
BIP340 tagged-hash challenge; they differ only in the **nonce sign**: BIP340's even-Y `R`
pins `k` given `r`, while
a raw (`normalized = false`) Schnorr `r` leaves `k = ±k` (the ECDSA situation).

```
e = bip340_challenge(r, p_x, h) = SHA256(tag‖tag‖r_x‖p_x‖h) mod n
    where tag = SHA256("BIP0340/challenge")
k = (s − e·d_canon) mod n
```

`d_canon` is the **even-Y canonical** private key: if `d·G` has odd `Y`, use `n − d`
(`even_y_canonical`, [curve-ops/src/lib.rs](rust/crates/curve-ops/src/lib.rs)).
`p_x` is the even-Y pubkey x; `r` passes through as the full field x-coordinate.

**Test:** `schnorr_round_trip_secp256k1` (full-point R = k·G reconstruction)
and `schnorr_forces_even_y_internally` (raw odd-Y key yields the same `k`) —
curve-ops/tests/recover_nonce.rs.

### EdDSA (Ed25519, Ed448)

EdDSA is **algebraically Schnorr** on a twisted-Edwards curve of prime order `L`,
with secret scalar `a`, base point `B`, public key `A = a·B`, and nonce `k`:

```
e = H(R_enc ‖ A_enc ‖ M) mod L          (the challenge; precomputed, see below)
k = (s − e·a) mod L
```

There is **no even-Y canonicalisation** — `A_enc` is a full encoded point, so the
recovered `α = a` is unique and the solve predicate is `encode(α·B) == A_enc`. (Challenge
hash, encodings, and the prime order `L` are in *Twisted-Edwards structure* above; `e`
enters the samples as `msg_hash`.)

**HNP mapping** (mirrors Schnorr):
`aᵢ = −sᵢ`, `tᵢ = −eᵢ (mod L)`, giving `kᵢ = −aᵢ + tᵢ·α` — the same `−a` relation
as ECDSA/Schnorr, so the embedding and decode are identical.

**Duplicate-nonce / k==d.** Same closed forms as Schnorr without the even-Y fold:
two same-`R_enc` signatures give `a = (s₁ − s₂)/(e₁ − e₂) mod L`; a single
signature whose nonce equals the key (`R_enc == A_enc`) gives `a = s·(1 + e)⁻¹
mod L`. Each candidate is accepted only after `encode(a·B) == A_enc`.

**Test:** the Rust oracles `ed25519_synth_signature_verifies_under_reference` /
`ed448_synth_signature_verifies_under_reference` (a planted-nonce signature
verifies under the reference libraries) and `recover_nonce_round_trips`
(curve-ops/src/eddsa.rs); the Go `TestEd25519ScalarMulBaseMatchesStdlib` /
`TestEd448ScalarMulBaseMatchesRFC8032Vector` (internal/eddsa); and the gapless
recovery matrices (rust/crates/tools/tests/lattice_matrix.rs,
internal/recover/recovery_matrix_test.go).

### ECDSA duplicate-nonce recovery

When two ECDSA signatures by one key reuse a nonce they share `r`, and the key
falls out algebraically:

```
k = (m₁ − m₂) / (s₁ − s₂) mod n        (m_i = msg_hash_i)
d = (s₁·k − m₁) / r mod n
```

A candidate is accepted **only** after verifying `d·G == pubkey`
([internal/recover/recover.go](internal/recover/recover.go)). For a [[normalized]]
source either `s` may have been flipped to `n − s`, so all four `(±s₁, ±s₂)` variants are
tried and the verify gate picks the right one.

### Schnorr duplicate-nonce recovery

When two Schnorr signatures by one key reuse a nonce they share `r` (the
x-coordinate of `k·G`). From `s = k + e·d_canon`:

```
e_i = bip340_challenge(r, p_x, h_i)
d_canon = (s₁ − s₂) / (e₁ − e₂) mod n     (when e₁ ≠ e₂)
k = s₁ − e₁·d_canon mod n
```

`d_canon` is the even-Y canonical key (same convention as [[`recover_nonce` for Schnorr|Schnorr]]),
so the recovered key is **always** the even-Y representative (verify gate: `d_canon·G`
even `Y`, `x == pubkey_x`). A raw (`!normalized`) source whose signing key was not even-Y
canonical flips the closed form's sign, so both `±d_canon` are tried
([internal/recover/recover.go](internal/recover/recover.go), `RecoverDupNonceSchnorr`).

**Test:** `TestRecoversPlantedDupNonceSchnorrK256` /
`TestRecoversPlantedDupNonceSchnorrAllCurves` (the closed form, all curves),
`TestRecoversRawSchnorrDupNonce` (the raw sign-flip variant),
`TestNoRecoveryWhenNotAGenuineReuseSchnorr` (the even-Y verify gate) —
internal/recover/recover_test.go; the gapless method×algo×curve grid by
`TestRecoveryMatrixCoversEveryCell` (recovery_matrix_test.go).

### k == d (nonce equalled the key)

A degenerate single-signature leak: the nonce equalled the private key, so the
signing point `R == Q` (the pubkey) and the key falls out of one signature.

```
ECDSA:   detected by r == Q.x mod n;                      d       = h·(κ − r)⁻¹ mod n,                 κ ∈ {s, n−s}
Schnorr: detected by r == pubkey_x;                       d_canon = s·(1 + e)⁻¹ or s·(e − 1)⁻¹ mod n,   e = bip340_challenge(r, pubkey_x, h)
EdDSA:   detected by masked-y(R_enc) == masked-y(A_enc);  a       = s·(1 + e)⁻¹ or s·(e − 1)⁻¹ mod L,   e = msg_hash
```

Detection compares the **negation-invariant coordinate** — the x-coordinate on
Weierstrass (`−(x,y) = (x,−y)`), the y-coordinate on twisted-Edwards
(`−(x,y) = (−x,y)`, so the RFC 8032 x-sign bit is masked off `R_enc`/`A_enc`). A
match pins `k = ±d` (resp. `±a`), and **both** signs are recovered: ECDSA folds the
nonce sign into `s` (negating `k` negates `s` at fixed `r`), so enumerating
`κ ∈ {s, n−s}` covers it **unconditionally** — raw sources included, not only the
`low_s` fold; Schnorr/EdDSA carry it in the denominator, `(1 + e)⁻¹` for `k = +d` and
the sibling `(e − 1)⁻¹` for `k = −d`, each with its own inverse-exists guard. Every
candidate is verify-gated (`d·G == pubkey` for ECDSA; even-Y + `x == pubkey_x` for
Schnorr; `a·B == A_enc` for EdDSA), so a coincidental coordinate match is rejected.

**Test:** ECDSA — `TestRecoversPlantedKEqualsDK256` / `TestRecoverKEqualsDAllCurves`
/ `TestRecoverKEqualsDLowSFlip` / `TestRecoverKEqualsDRejectsCoincidentalRMatch`;
Schnorr — `TestRecoversPlantedKEqualsDSchnorrK256` /
`TestRecoverKEqualsDSchnorrAllCurves` / `TestRecoversRawSchnorrKEqualsD` /
`TestRecoverKEqualsDSchnorrRejectsCoincidentalRMatch` —
internal/recover/recover_test.go.

### k == h (nonce equalled the message hash)

The sibling of `k == d`: the nonce equalled the per-signature message digest — the
"`k = SHA256(m)` is random enough" footgun. With `k = h` the signing point `R =
h·G`, so detection is `r == x(h·G)`.

```
ECDSA:   detected by x(h·G) mod n == r;    d       = (s·κ − h)·r⁻¹ mod n,  κ ∈ {h, n−h}
Schnorr: detected by x(h·G)      == r;     d_canon = (s − κ)·e⁻¹ mod n,    κ ∈ {h, n−h},  e = bip340_challenge(r, pubkey_x, h)
EdDSA:   detected by masked-y(encode(c·B)) == masked-y(R_enc); a = (s − κ)·e⁻¹ mod L,  κ ∈ {c, L−c},  c = H′(M) mod L,  e = msg_hash
```

The negation-invariant-coordinate match (x on Weierstrass, masked y on
twisted-Edwards) pins `k = ±h` (resp. `k = ±c` for EdDSA), so both nonce signs `κ`
are tried; for ECDSA that also absorbs the low-`s` fold, and a raw Schnorr odd-Y key
uses the same `±d_canon` enumeration as dup-nonce. EdDSA compares the **masked** `y`
of `R_enc` (x-sign bit cleared), so `k = −c` is caught too — `κ ∈ {c, L−c}`. Each
candidate is verify-gated (`d·G == pubkey` / `a·B == A_enc`), so a coincidental match
recovers nothing.

**EdDSA candidate.** EdDSA's `msg_hash` is the *post-nonce* challenge `e`, not a
pre-nonce message hash, so the candidate `c` cannot be `msg_hash`; it is the
dropped-prefix nonce `c = H′(M) mod L`, read little-endian, with `H′` = SHA-512
(Ed25519) or SHAKE256 with 114 output bytes and no `dom4` prefix (Ed448).

**Test:** the gapless method×algo×curve grid `TestRecoveryMatrixCoversEveryCell`
(the `k==h` row, recovery_matrix_test.go); `TestHEqualsDRejectsNormalECDSASignature`
/ `…Schnorr…` / `…EdDSANonceNotCandidate` (the verify gate) and
`TestHEqualsDRecoversRawOddYSchnorr` (internal/recover/hequalsd_test.go); the PG
ingest wiring `TestHandleRecoversHEqualsH` / `…EdDSA` (internal/ingest/worker); and
the `nonce_is_hash` verify-corpus scenario.

### k == qx / k == qy (nonce equalled a public-key coordinate)

Two more single-signature leaks: the nonce equalled a coordinate of the signer's own
public key `Q` — `k = qx` (the affine x) or `k = qy` (the affine y). Unlike `k == d`
(self-referential — the candidate *is* the unknown `d`) and `k == h` (a per-signature
value), the candidate here is a **known per-pubkey constant**.

Recovery is the known-candidate closed form (the `k == h` forms with candidate
`c ∈ {qx, qy}` reduced mod the order):

```
ECDSA:   d       = (s·κ − h)·r⁻¹ mod n,   κ ∈ {c, n−c}
Schnorr: d_canon = (s − κ)·e⁻¹ mod n,     κ ∈ {c, n−c},  e = bip340_challenge(r, pubkey_x, h)
EdDSA:   a       = (s − κ)·e⁻¹ mod L,     κ ∈ {c, L−c},  e = msg_hash
```

`qx` is the field x directly (`int(pubkey bytes) mod n`); `qy` is the affine y — the RFC
8032 encoding itself for twisted-Edwards. The coordinate not carried directly (Weierstrass
`qy`, twisted-Edwards `qx`) is recovered by solving the curve equation.

Detection reuses the negation-invariant-coordinate match, so `k = ±qx` / `±qy` are both
caught and recovered by the `κ ∈ {c, n−c}` enumeration, each verify-gated (`d·G == Q`).
`k == qx`/`qy` are distinct from `k == d`: they target `x((qx mod n)·G)`, not `Q.x`.

**Test:** the gapless method×algo×curve grid `TestRecoveryMatrixCoversEveryCell` (the
`k==qx`/`k==qy` rows, recovery_matrix_test.go); `TestRecoverKEqualsQx*` /
`TestRecoverKEqualsQy*` across ECDSA/Schnorr/EdDSA plus the ECDSA negated-nonce variant
`TestRecoverKEqualsQxECDSANegated` (internal/recover/recover_test.go) — the ±candidate
enumeration is the shared known-candidate primitive the k==h / k==−d/−a/−c tests drive;
the PG ingest wiring `TestHandleRecoversKEqualsQx`
(internal/ingest/worker); and the ECDSA `k_equal_qx` / `k_equal_qy` verify-corpus scenarios.

### Cross-key shared-nonce recovery

A nonce reused across **different** keys: two signers drew the same nonce value
`k` (a shared / faulty RNG), so the signing point `R = k·G` — and hence `r` — is
identical even though the keys differ. The pair alone does not recover anything,
but if **one** key is already known, its signature reveals the shared `k`, and
every other key in the group falls out of its own signature:

```
known A (d_A, sig (r, s_A, h_A)):  k   = s_A⁻¹·(h_A + r·d_A) mod n     (ECDSA NonceFromKey)
unknown B (sig (r, s_B, h_B)):     d_B = (s_B·k − h_B) · r⁻¹ mod n     (ECDSA KeyFromKnownNonce)
```

- **ECDSA:** `r = R.x mod n`, so B's nonce is `±k`; both `{k, n−k}` are tried.
- **Schnorr:** for **BIP340** (`normalized = true`) the even-Y `R` pins `k`, so a
  shared `r` means a shared `k`; `k = s_A − e_A·d_canon,A`, then
  `d_canon,B = (s_B − k)·e_B⁻¹ mod n`. For a **raw** (`normalized = false`) source `R`
  is not even-Y, so B's nonce is `±k` (like ECDSA — both `{k, n−k}` tried) and the known
  lever A may itself be odd-Y, so the shared nonce is derived from both `±d_canon,A`.
  Every candidate is verify-gated (the Schnorr even-Y check: `d_canon·G` has even `Y`
  and `x == pubkey_x`), so a wrong sign yields no key, never a false one.
- **EdDSA:** `r = R_enc` is the full encoded point, so the same `r` means the same
  `k` exactly; `k = s_A − e_A·a_A`, then `a_B = (s_B − k)·e_B⁻¹ mod L`, verified
  `a_B·B == A_B` (`e` is the precomputed challenge).

A recovered key becomes a known lever for further groups, so recovery iterates to a
fixpoint (`recover.{NonceFromKey,KeyFromKnownNonce}{,Schnorr,EdDSA}`,
[internal/recover/recover.go](internal/recover/recover.go)).

**Test:** `TestCrossKeyECDSARecoversOtherKey` / `TestCrossKeyECDSAAllCurves` /
`TestCrossKeyECDSAAbsorbsLowSFlip` / `TestCrossKeyECDSARejectsWrongNonce`,
`TestCrossKeySchnorrRecoversOtherKey`, `TestCrossKeyEdDSARecoversOtherKey` —
internal/recover/known_nonce_test.go.

### Cross-key cycle recovery (no known key)

When **no** key in a reuse group is known, the lever above has nothing to bootstrap
from — but a *cycle* of shared nonces still recovers every key (Brengel–Rossow).
Build the bipartite graph with a node per public key and per nonce value `r`, and an
edge per signature. Each signature is one **linear** equation in the unknowns
`k_j` (shared nonce per `r`) and `d_i` (key per pubkey), because `r_j` is observed:

```
ECDSA:    s·k_j − r·d_i = h
Schnorr:  1·k_j + e·d_i = s,   e = bip340_challenge(r, pubkeyX, h)
EdDSA:    1·k_j + e·a_i = s,   e = msg_hash (precomputed challenge)
```

A connected component with `V` nodes and `E ≥ V` edges (circuit rank `E − V + 1 ≥ 1`,
i.e. it contains a cycle) is generically full-rank over the prime field `Z/nZ`
(`Z/LZ` for EdDSA), so its nonces `k_j` are uniquely determined by Gaussian
elimination; a tree (`E = V−1`) is underdetermined and recovers nothing. The
4-equation base case is two keys that each sign under two shared nonces (`d1—r1—d2—r2—d1`).

The linear solve is an **untrusted nonce oracle**: a key is recovered only by
feeding a determined `k_j` back into the verified `KeyFromKnownNonce*` primitive
(`d·G == pubkey`, with the `±k` / `±d_canon` enumeration), so a coincidental
collision, a wrong sign, or a rank-deficient solve yields no key rather than a false
one (`recover.SolveModLinear`, [internal/recover/cycle.go](internal/recover/cycle.go);
`reuse.CycleDetect`, [internal/reuse/cycle.go](internal/reuse/cycle.go)).

**±k sign recovery.** Because `r` is the x-coordinate of `R = k·G` and `−R = (n−k)·G`
shares it, one `r`-node can bundle ECDSA edges whose true nonce was `k` on some and
`n−k` on others (low-s flips `s ↔ n−s`, negating `k`). Each edge carries a hidden sign
`σ_e ∈ {±1}`, so the all-`+` model `s·k_j − r·d_i = h` misstates the flipped edges,
leaving the component **inconsistent** (over-determined) or **consistent but wrong**
(exactly determined — its nonces fail verification). Recovery searches per-edge signs
over a cycle (edge 0 gauge-fixed `+1`, `2^(E−1)` assignments), keeping an assignment
only if a determined `σ_e·k_j` verifies through `KeyFromKnownNonce*`; the lever fixpoint
then propagates. **ECDSA and raw (`normalized = false`) Schnorr** need this; **BIP340** Schnorr (even-Y
`R`) and EdDSA (full `R_enc`) pin one `r` ⟹ one `k`, so the all-`+` model is already exact.

**Test:** `TestSolveModLinear*` (internal/recover/cycle_test.go);
`TestCycleRecoversPlanted4Cycle` / `TestCycleRecoversCompleteBipartite` /
`TestCycleTreeIsUnderdetermined` / `TestCycleRecovers{Schnorr,EdDSA}4Cycle` /
`TestCycleCrossAlgoSameRSplit` / `TestCycleBootstrapsSignConflatedComponent` /
`TestCycleRecoversConsistentButWrong4Cycle` / `TestCycleSkipsGenuinelyUnrecoverable` /
`TestCycleSignRecoversInconsistentAlongsideClean` / `TestSignSearchBudgetStuck` /
`TestSignSearchRecoversAtGirth` (internal/reuse/cycle_test.go, cycle_internal_test.go);
the end-to-end reuse-solver recovery + STUCK defer — `TestReuseSolverRecoversAndDedups` /
`TestReuseSolverMarksStuck` (internal/reuse/solver_test.go).

### Small-nonce recovery

A nonce that is **small in absolute value** (`k < 2^b` for a small `b` — a buggy
RNG, a counter, a constant) is a single-signature key break, but it cannot be seen
from a signature: `r = x(k·G)` is a full-width, random-looking field element even
for `k = 1`. Once `k` is known the key falls out exactly as in the known-nonce case
above: `d = (s·k − h)·r⁻¹ mod n` (ECDSA), `d_canon = (s − k)·e⁻¹ mod n` (Schnorr),
`a = (s − k)·e⁻¹ mod L` (EdDSA).

The nonce is resolved by a **Bloom filter + baby-step/giant-step (BSGS)** path
for the **6 non-brainpool
curves** — secp256k1, P-256/384/521, Ed25519, Ed448 — up to **`k < 2^32`**. A per-curve
Bloom filter over the small-nonce `r`-values gives the candidate hit; a BSGS
meet-in-the-middle scan then resolves the exact `k`. BSGS is authoritative, so a Bloom
false positive yields a scan that finds nothing ([internal/smallbloom](internal/smallbloom)).

Because `x(k·G) = x((n−k)·G)`, a Weierstrass `r` reveals the nonce only up to sign:
detection also catches `k = n − small`, and recovery reconciles `±k` (ECDSA's
`KeyFromKnownNonce` already does, also absorbing the `low_s` flip; Schnorr tries
both `{k, n−k}` since the even-Y convention fixes the sign). So "small nonce" means
`min(k, n−k) < 2^b` — for EdDSA too: although `r = R_enc` carries the sign of `x` so
`k` and `L−k` encode differently, detection also probes the negation twin
`encode(−R)` (the RFC 8032 sign bit flipped),
so it likewise covers `min(k, L−k) < 2^b`. Every candidate is accepted only on
`d·G == pubkey`, so a coincidental `r`-match (probability ≈ `2^b / n`) recovers nothing.

**Test:** `TestConfirmRoundTrips32` / `TestMayContainTwoSidedCatchesNearOrderEdDSA` /
`TestEd25519ConfirmResolvesNearOrderNonce` (internal/smallbloom);
`TestSmallNonceBloomInlineBreak` /
`TestRecordSmallNonceBreakRecoversAndRecordsClass5` (internal/pgstore); the shared
`smallnonce.Recover` ±k dispatch by `TestRecoverSchnorrBothParities` /
`TestRecoverEdDSANearOrderNonce` (internal/smallnonce).

### Small private key

The same machinery breaks a key whose **private key** is small. A public key is `Q = d·G`,
and the small-nonce Bloom filter holds the `r`-encoding of `k·G` for every `k < 2^b`, so
`Q`'s probe-key (`x(Q)` for Weierstrass, `encode(Q)` for EdDSA) is in the filter **iff
`min(d, order−d) < 2^b`** — i.e. `d < 2^32 ⇒ x(d·G) ∈` the small-nonce table. The BSGS
confirm returns `κ = min(d, order−d)` and the key is `κ` or `order−κ`, selected by
`d·G == Q` (ECDSA SEC1 / Schnorr even-Y / EdDSA `encode(a·B) == A_enc`). No signature is
needed; the scalar IS the private key.
**Test:** `TestKeyFromScalar{ECDSA,Schnorr,EdDSA}` (internal/recover);
`TestApplyIngestSmallPrivatekeyRecovery` (internal/pgstore).

## The HNP reduction

> **The HNP reduction works entirely mod the group order `n` (`L` for EdDSA), never the
> field prime `p`.** Every reduction, inverse, and multiplication in the lattice
> construction is mod `n`; the field prime `p` enters only point arithmetic, upstream of
> the reduction.
>
> **Test:** `fact_hnp_modulus_is_the_group_order` (hnp/src/lib.rs) — the built
> instance's modulus equals `curve.order()`.

Each [[signature]] becomes one [[HNP sample]] `(aᵢ, tᵢ)` — a linear relation
in the unknown [[α]] `= d` whose residue is the (small, because biased)
nonce:

- **ECDSA:** `aᵢ = −sᵢ⁻¹·hᵢ mod n`, `tᵢ = sᵢ⁻¹·rᵢ mod n`
  ([hnp/src/lib.rs](rust/crates/hnp/src/lib.rs)). From
  `s = k⁻¹(h + r·d)` this gives `kᵢ = tᵢ·α − aᵢ (mod n)`.
- **Schnorr:** `aᵢ = −sᵢ mod n`, `tᵢ = −eᵢ mod n`
  ([hnp/src/lib.rs](rust/crates/hnp/src/lib.rs)). From Schnorr `s = k + e·d`
  this gives `kᵢ = tᵢ·α − aᵢ (mod n)` — the **same** `−a` relation as ECDSA.
- **EdDSA:** `aᵢ = −sᵢ`, `tᵢ = −eᵢ mod L` ([hnp/src/lib.rs](rust/crates/hnp/src/lib.rs),
  `eddsa_hnp_pairs`) — Schnorr's derivation with the challenge precomputed
  (`eᵢ = msg_hash`), so the same `kᵢ = tᵢ·α − aᵢ` relation holds mod `L`. The
  shared `−a` relation makes the embedding and decode identical across all three
  schemes; only the `(a,t)` derivation and the solve predicate differ.

The `(a, t)` shape makes the solver algorithm-agnostic: the lattice reduction never
sees ECDSA vs Schnorr vs EdDSA, only samples. The [[bias]] bounds each `|kᵢ| < X`, so
`α` is the unique scalar making *all* `m` residues small at once. Finding it is
**uSVP-with-[[predicate]]**: the short target vector of the [[basis]] encodes the small
`kᵢ`, and the [[predicate]] confirms the decode. The predicate is per-algorithm: ECDSA
`α·G == pubkey`; Schnorr `(α·G).x == pubkey_x` then even-Y canonicalisation; EdDSA
`encode(α·B) == A_enc` (full encoded-point equality, no canonicalisation)
(`solve_ecdsa`/`solve_schnorr`/`solve_eddsa`, [hnp/src/lib.rs](rust/crates/hnp/src/lib.rs)).

**Test:** the ECDSA `(a,t)` entries + Kannan embedding are pinned byte-for-byte by
`ecdsa_construction_matches_sage_basis`, and the uSVP-with-predicate solve by
`solve_ecdsa_recovers_the_key_from_a_reduced_basis` (hnp/src/lib.rs). The Schnorr and
EdDSA arms share that embedding under the unified `−a` convention, pinned by
`corpus_recovers_every_key` (worker/tests/parity.rs) and the planted-bundle synth
`synth_schnorr_bundle_recovers_even_y_key` (tools/src/synth.rs).

## Bias model

- `nbits = n.bit_length()`; `klen = nbits − bias_size` is the number of
  **unknown (unbiased) bits** per nonce — the bits the attacker does not know.
- **[[Bound]]** `X = 2^klen` is the magnitude bound on each `|kᵢ|`. Larger
  `bias_size` ⇒ smaller `klen` ⇒ smaller `X` ⇒ shorter target vector ⇒
  easier reduction. This is *why* more bias = easier attack.
- **[[Centering]]** (derived, not stored,
  [`centering_for`](rust/crates/hnp/src/lib.rs)): on iff `zero` bias,
  prefix/suffix, and `!normalized`. When on, a `shift = X/2 = 2^(klen−1)` centres
  each `aᵢ` so `|kᵢ| < X/2` instead of `0 < kᵢ < X`
  ([hnp/src/lib.rs](rust/crates/hnp/src/lib.rs)); it is exactly `0` when
  off. Because ECDSA and Schnorr share the `kᵢ = tᵢ·α − aᵢ` relation (Schnorr
  `aᵢ = −sᵢ`) the one uniform shift centres both. A `normalized` `±k`
  nonce is already centred, so re-centring it breaks recovery. See [[centering]].

**Test:** `fact_centering_shift_is_half_the_bound` (hnp/src/lib.rs) — `shift
== 2^(klen−1) == X/2` when centering is on, exactly `0` when off; the derivation
rule by `centering_is_derived_from_bias_type_position_and_normalization`. That a
raw Schnorr zero genuinely *gains* from the shift (recovers at a lower signature
count with `centering=true` than `false`) is pinned by
`raw_schnorr_zero_recovers_at_lower_count_with_centering` (rust/crates/tools/src/synth.rs).

## Kannan embedding and the lattice

- **[[Embedding factor]]** `τ = ⌈2^(klen−1) / √3⌉` — the smallest integer `t`
  with `3·t² ≥ 2^(2(klen−1))` ([hnp/src/lib.rs](rust/crates/hnp/src/lib.rs)).
- The integer [[basis]] is the Kannan embedding
  ([hnp/src/lib.rs](rust/crates/hnp/src/lib.rs)). With
  **[[eliminate_alpha]]** on (every production row) the last sample folds into the
  rest to drop `α`, so `m` samples give dimension `m + 1`: `m−1` modular rows (`n`
  on the diagonal), one `t`-row (tail `1`), one `a`-row (tail `τ`).
- A reduced row **decodes** to a [[candidate α]] only if its `τ`-tail is
  `±τ` (else the row carries no candidate); the sign of the tail picks
  whether the `α`-coordinate holds `+d·τ` or `−d·τ`
  (`decode`, [hnp/src/lib.rs](rust/crates/hnp/src/lib.rs)). 
- **Extended HNP** (`ehnp.rs`) handles a *zero-middle* bias — a known-zero
  window at bit `offset` of width `bias_size`, with free bits on both sides —
  by splitting each nonce into `k_low·w_low + k_high·w_high` and weighting so
  both halves land at magnitude `≈ τ`
  ([hnp/src/ehnp.rs](rust/crates/hnp/src/ehnp.rs)). The plain
  prefix/suffix case is `offset == 0` or `offset + bias_size == nbits`.

**Test:** τ — `embedding_factor_matches_reference`; dimension — `fact_eliminate_alpha_drops_one_dimension`
(`m+1` with eliminate-α vs `m+2` without); decode `±τ` rule — `decode_recovers_key_from_planted_short_vector`
(ehnp.rs) and `decodes_the_winning_row_to_the_private_key`; extended/zero-middle —
`basis_has_expected_dimension_and_corner_entries` and `rejects_degenerate_endpoints_and_zero_size`
(ehnp.rs).

## `msg_hash` reduction

The math layer consumes `h` with a single `% n` and **no further truncation**.
The `bits2int` width-normalization (RFC 6979 §2.3.2 — the leftmost `qlen = nbits`
bits of the digest) is the **extractor's** job, done before submit. See the ECDSA
warning above and [[msg_hash]].

**Test:** the math layer's no-truncation `h % n` on wide hashes — `parity_corpus_consistency`
(real `h ≥ n` rows, curve-ops/tests/recover_nonce.rs); the deterministic-nonce
RFC 6979 reproduction (analysis correlation target) — `test_proper_reproduces_published_rfc6979_vectors`
and `test_proper_matches_reference_rfc6979` (analysis/writeback/tests/test_rfc6979.py).

## Normalization and orientation

The `normalized` boolean, the `{k, n−k}` [[orientation]] ambiguity, and the
worker's bounded **orientation reconciliation** for a `normalized` *common* bundle
are defined in the glossary — see [[normalized]], [[orientation]], and
[[reconcile orientation]]. The load-bearing math: a recovered nonce is
known only up to `{k, n−k}` because `(k·G).x = ((n−k)·G).x`, so the confirmed
[[bias class]]/[[bias size]] picks the true orientation — a leading-zeros bias
cannot hold for both `k` and `n−k`. A raw (`!normalized`) source needs no
disambiguation (`k = k_recovered`).

**Test:** low_s `n − s` flip — `TestRecoversLowSWhenSFlipped` (internal/recover/recover_test.go);
orientation disambiguation by the seed bias — `test_normalized_large_nonce_labeled_zero_prefix`
(analysis/classification/tests/test_orientation.py), with both orientations matched independently by
`test_both_orientations_are_matched_independently` (analysis/writeback/tests/test_correlation.py).
