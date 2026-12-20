# Extractors — overview

Extractors are the **external producers** to the left of the `bn` binary in the
[architecture overview](../architecture/overview.md#system-diagram). They are
out of scope of the `bn` pipeline: the pipeline defines the boundary they submit
to, not the extractors themselves. Code lives under
[`extractors/`](../../extractors/); each per-source page documents its design.

## The one contract: `IngestService`

Every extractor — regardless of source, language, or cadence — submits through
the single gRPC surface in
[`ingest.proto`](../reference/schemas.md): `SubmitBatch` (unary, for periodic
dumps) and `SubmitStream` (client-streaming, for live taps). A `SubmitRequest`
carries a client-generated `submission_id` (trace/correlation only, **not** a
dedup key) and one `Bundle`.

A **`Bundle` is the unit of work**: all `Signature`s for *one* target pubkey
that share a `curve`, `algo`, and `source`. The `Signature` `(msg_hash, r, s)`
triple is fixed-width per the bundle's curve, with per-algo field meanings (for
EdDSA, `msg_hash` is the precomputed challenge and `r` is the compressed
`R_enc`). Byte order is per-algo, not uniform: `msg_hash`/`s` are big-endian for
every algo, but `r` is big-endian only for ECDSA/Schnorr (the field
x-coordinate) — for EdDSA, `r` (`R_enc`) is a point encoding and travels in its
native little-endian RFC 8032 form, never reversed (see
[solana](solana.md#byte-order)). The message shapes, required fields, and
per-algo semantics are defined in the [Schemas reference](../reference/schemas.md);
the `Curve` and `Algo` enum values in the [Constants reference](../reference/constants.md).

## The dedup contract

**Producers need not deduplicate; the store collapses duplicates structurally
via the `bn.signatures` `UNIQUE (key_id, r, msg_hash)` PK**.
Grouping
signatures by pubkey into one `Bundle` is convenient but not required — the
store dedups across bundles. Extractors also do **no** `min_sigs` filtering: the
scheduler decides feasibility from `attack_params`.

Two normalisations the **producer must apply before submit** (the validator only
enforces width):

- **`msg_hash`** is `bits2int(H(m))` per RFC 6979 §2.3.2 — the leftmost `qlen`
  bits of the signed digest (zero-padded if shorter), big-endian to the curve
  field width. (Canonical definition in [CONTEXT.md](../../CONTEXT.md).)
- **`pubkey`** is compressed SEC1 (x-only for BIP340 Schnorr).

## Source registration (prerequisite)

The `source` string on every `Bundle` **must already exist** in `bn.sources`
([Database reference](../reference/database.md)) or the ingest API rejects the
bundle. One source per producer; sub-source variants live in per-signature
metadata. Each row
declares `normalized`, a boolean nonce-orientation flag:

| `normalized` | Meaning |
|---|---|
| `false` = raw | The scheme's `±k` convention is **not** applied — the nonce keeps its as-signed orientation (ECDSA `s` left as produced, so both `s` and `n − s` may appear; BIP340 `R` not forced even-Y) |
| `true` = normalized | The scheme's `±k` convention **is** applied — **low_s** for ECDSA (`s ≤ n/2`) or **even-Y** for BIP340 Schnorr (`R` forced even-Y) |

`normalized` is **load-bearing for recovery**, not cosmetic: the dup-`r` inline
recovery enumerates the `s, n−s` variants only for `normalized` sources, and the
HNP bias model depends on the nonce orientation. A wrong value silently degrades
recovery, so it is **established from the protocol, not guessed**. The scheduler
resolves it through the per-param `AttackParam.normalized` / `.centering` /
`.reconcile_orientation` flags.

Register sources via the embedded subcommand, which demands the orientation
explicitly (`--normalized` / `--no-normalized`):

```sh
bn register-source --name bitcoin  --normalized    --description "ECDSA + Schnorr on secp256k1"
bn register-source --name dnssec   --no-normalized  --description "ECDSA RRSIG over P-256 / P-384; EdDSA over Ed25519 / Ed448"
```

It is idempotent on an exact match and **errors** on a `normalized` conflict —
it will not silently overwrite. To change `normalized` after data has landed,
delete the row by hand, re-register, and accept that dup-`r` outcomes for that
source need re-running.

## Inventory

`source` and `normalized` are the values registered in `bn.sources`. All target
curves are representable in the proto `Curve` enum; no source uses the
Brainpool curves — they are **deprecated** (dropped from scope), retained in the
enum only for decode/recovery of already-ingested data
([Constants reference](../reference/constants.md)). `solana`, `cardano`, and
`dnssec` are the Edwards-curve (EdDSA) sources; every other source is
short-Weierstrass (ECDSA/Schnorr).

| `source` | `normalized` | Lang | Algo / curves | Cadence (submit path) | Page |
|---|---|---|---|---|---|
| `bitcoin` | `true` | Rust | ECDSA + Schnorr / secp256k1 | live tap, `SubmitStream` (per block) | [bitcoin](bitcoin.md) |
| `eth-mainnet`, `eth-gnosis`, `eth-polygon`, `eth-bsc` | `true` | Rust | ECDSA / secp256k1 | live tap, `SubmitStream` (per block) | [ethereum](ethereum.md) |
| `solana` | `false` | Rust | EdDSA / Edwards25519 | archival catch-up (Old Faithful only), `SubmitStream` (per slot) | [solana](solana.md) |
| `cardano` | `false` | Rust | EdDSA / Edwards25519 | live tap, `SubmitStream` (per block, n2n) | [cardano](cardano.md) |
| `dnssec` | `false` | Go | ECDSA / P-256, P-384; EdDSA / Ed25519, Ed448 | live tap, `SubmitStream` (buffered per-pubkey) | [dnssec](dnssec.md) |
| `tls` | `false` | Go | ECDSA / P-256, P-384, P-521 | offline batch, `SubmitBatch` | [tls](tls.md) |
| `pypi` (deprecated) | `false` | Go | ECDSA / P-256, P-384, P-521 | offline batch, `SubmitBatch` | [pypi](pypi.md) |
| `apk` (deprecated) | `false` | Rust | ECDSA / P-256, P-384, P-521 | offline batch, `SubmitBatch` | [apk](apk.md) |

`git` is **deprecated** as an active source: it is no longer
seeded, registered, or reported, so it is not in the inventory above. Its
two-stage extractor code and design doc ([git](git.md)) are retained but do not
feed the live pipeline.

The `dnssec` source has **two producers**: the active
[DNSSEC crawler](dnssec.md) (live tap) and the passive
[OpenINTEL extractor](openintel.md) (offline OpenINTEL `fdns` Parquet, also
`SubmitStream`). Both submit the same raw ECDSA/EdDSA RRSIGs under `dnssec`;
per-signature provenance does not separate them.
