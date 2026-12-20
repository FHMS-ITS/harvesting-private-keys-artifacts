# Solana extractor

> Streaming-only Rust extractor sourced **exclusively** from
> [Old Faithful](https://old-faithful.net) — the Solana historical CAR
> archive project — self-hosted ephemerally, **one epoch consumed at a
> time**: download an epoch's CAR file, serve it locally via `faithful-cli`,
> run this extractor bounded to that epoch, then delete the CAR + index files
> once its run completes (the driver prefetches the next epoch in parallel, so
> at most two are on disk). Never a live RPC node, never a permanently-retained ledger or
> archive window. Signatures flow `slot → process_slot → SubmitStream`; no
> intermediate storage, same as every other extractor in the tree. The
> first EdDSA/Ed25519 source.

Extracts every Ed25519 signature Solana attaches to a transaction: the
outer transaction's required signers (ordinary transfers/program calls
*and* validator vote transactions), plus every signature verified through
the native Ed25519 precompile program embedded in instruction data. The EdDSA threat model applies unchanged — RFC 8032 EdDSA derives its nonce
deterministically, while hedged/randomized and faulty-RNG Ed25519 signers can
bias or reuse it; this extractor observes everything and lets the pipeline's
scheduler decide what's attackable, with no presumed recovery rate.

## Data source: self-hosted Old Faithful, one epoch at a time

A Solana full node's ledger + accounts-db runs into the TBs — nothing like
Bitcoin's ~600 GB or an Ethereum archive node. Old Faithful's own CAR
archive is the same problem in a different format if retained wholesale:
"100s of GB **per epoch**" per the project's own docs, and real measurement
confirms it — recent epochs are enormous (epoch 800 ≈ 824 GB), though
genesis-era epochs are far smaller (epoch 0 ≈ 4.3 GB, epoch 1 ≈ 9 GB, epoch
2 ≈ 14.6 GB — epoch size tracks real chain throughput growth). Retaining
the whole archive, or even a large trailing window of it, reintroduces the
disk-space problem this extractor exists to avoid.

**The production model is therefore: self-host epochs ephemerally, at most
two CARs on disk at a time.** Download an epoch's CAR (`files.old-faithful.net`
— free, no auth) plus its indexes (built locally via `faithful-cli`), serve
it via a local `faithful-cli rpc` instance, point the extractor at it
bounded to exactly that epoch (`--min-epoch N --max-epoch N`), let the run
complete, then delete that epoch's CAR and index files. The extractor still
*consumes* one epoch at a time, but the
[`solana-ingest.py`](#production-runbook-greenfield-to-running-attacks)
automation prefetches the next epoch's CAR + indexes while the current one
is being served, so **peak transient disk holds two epochs at once** — each
one CAR size plus ~13% for indexes (measured: epoch 0's 4.29 GB CAR indexed
to 466 MB, epoch 1's 9.02 GB to 1.12 GB, epoch 2's 14.65 GB to 1.89 GB —
consistently ~11-13%), plus faithful-cli's transient `keys-N` index-build
scratch on the same volume during a build (pinned to `--scratch-dir`, not
`/tmp`; tens of GB per large CAR, budgeted conservatively by the driver's disk
check) — still bounded, far below the full archive, and not a
permanently-growing local store. See [Production runbook](#production-runbook-greenfield-to-running-attacks)
for the exact commands. **Plan disk headroom off the real epoch-size range
(4.3 GB to 800+ GB), not off the tiny genesis-era numbers above** — those
are cheap only because they're old; whatever epoch a from-genesis catch-up
is on by the time it reaches the present could need close to a TB of
transient headroom per cycle.

The alternative — Old Faithful's hosted endpoint (Triton,
`old-faithful.net`) — remains available if ever obtained, and the
extractor code doesn't care either way (`--old-faithful-url` is just a
gRPC URL to whichever `OldFaithful.OldFaithful` service is listening).
**It is not a public/free tier**, though: verified against
`docs.old-faithful.net`'s own gRPC examples, real access needs a
Triton-issued customer hostname (`customer-…-rpcpool.com:443`) and an
`x-token` auth header — there is no anonymous endpoint to just point at.
Absent that account, self-hosting per the above is the only path to real
chain data, and is now this extractor's documented production mode, not
just a smoke-test workaround.

Either data source has the same standing property: Old Faithful covers
"every block from genesis to the epoch before the ongoing one," with a new
epoch's CAR online 10-20 h after the epoch closes (an epoch is ~2-3 days).
**This extractor is therefore permanently ~2-4 days behind the chain
tip** — not a bootstrap gap that closes, a standing property of the data
source, self-hosted or not. A true live tap (a hosted RPC provider, or
Solana's separate "Dragon's Mouth" `yellowstone-grpc` live-streaming
product) is out of scope here by design; if the pipeline ever wants the
last few days, that is a second, independent extractor, not a mode of this
one.

## How the bytes flow

| | |
|---|---|
| Source code | [`extractors/solana/`](../../extractors/solana/) — Rust crate `solana-extractor` |
| Input | Old Faithful gRPC (`OldFaithful.OldFaithful` service — `StreamBlocks` only), normally a local `faithful-cli rpc` — no other network dependency |
| Algo / curve | EdDSA on Edwards25519 only (Solana has no other signature scheme) |
| Output | every attributed signature streamed to `bn api` via gRPC `SubmitStream`, one stream call per slot |

Per-slot flow (perpetual catch-up, same shape as the bitcoin/ethereum
tip-follow loop — see [Resume contract](#resume-contract)):

1. Old Faithful's real service (`old-faithful.proto`, verified against
   `rpcpool/yellowstone-faithful`) has **no explicit frontier/tip query** —
   `StreamBlocksRequest{start_slot, end_slot: optional}` is the only
   mechanism. The extractor walks one epoch at a time: for each selected
   epoch it opens a `StreamBlocks` call with
   `start_slot = max(last_extracted_slot + 1, epoch start)` and `end_slot` =
   the epoch's last slot. Without `--max-epoch`, an epoch window that yields
   no blocks is taken as the archive frontier (the server has nothing there
   yet), not a separate tip call: the pass ends, the process sleeps
   `--poll-interval-secs` and starts a new pass from the watermark — same
   tip-follow shape as bitcoin/ethereum, just without a discrete "what's the
   tip" RPC. With `--max-epoch` it walks through that epoch and exits once the
   watermark reaches it.
2. `BlockResponse.transactions` for each slot the stream yields. A slot
   with no block (a skipped leader slot) simply doesn't appear in the
   stream — not an error. A single slot's `BlockResponse` can be tens of MB
   (epoch 300's first block decoded to ~28 MB), well over tonic's 4 MiB
   default decode limit, so the client raises `max_decoding_message_size`
   to a bounded 256 MiB ceiling (`source.rs`); a frame past that still
   fails loud rather than being silently accepted.
3. For each transaction (declared order): slice the raw wire bytes into the
   signature block and the message bytes (see
   [Message decoding](#message-decoding)); for each of the first
   `numRequiredSignatures` signers, build and verify the EdDSA challenge
   (see [Challenge and verification](#challenge-and-verification)).
4. Scan the transaction's instructions for the native Ed25519 precompile
   program; extract and verify every embedded signature it declares (see
   [Ed25519 precompile signatures](#ed25519-precompile-signatures)).
5. Bundle assembly within the slot: group signatures by `(pubkey, curve,
   algo, source)` — one `Bundle` per distinct signer per slot. A validator's
   vote signatures, an app's transfer signatures, and any precompile-verified
   signatures for the same pubkey all share a bundle.
6. **One `SubmitStream` call per slot** — the durability boundary. A transient
   transport failure (a dropped connection / bn-api restart, surfacing as a
   gRPC `Unavailable`/`Unknown`/`DeadlineExceeded`/`ResourceExhausted`/`Aborted`)
   is retried with capped exponential backoff (1→30 s, 8 attempts ≈ 90 s),
   re-establishing the stream each attempt, so a network blip does not abort the
   epoch; a bn-api bundle rejection or a sustained outage still fails loud. The
   whole-slot re-submission is idempotent (dedup is `UNIQUE(key_id, r, msg_hash)`). On server
   ack: advance in-memory `last_extracted_slot`.
7. Every `--checkpoint-every` slots (and at end): atomically rewrite
   `progress.json` with `last_extracted_slot`.

## Message decoding

A Solana transaction's wire format is `compact_len(signatures) ‖ sig_1 … sig_n
‖ message_bytes` — the message is a literal byte-suffix of the raw
transaction, not something reconstructed from parsed fields (unlike
Bitcoin's sighash or Ethereum's typed RLP digest). The extractor slices
directly rather than re-serializing anything.

The static signer set is always `message.account_keys[0 ..
numRequiredSignatures]` (message header byte 0), for both the legacy
`Message` and versioned `MessageV0` shapes — a v0 message's Address Lookup
Table resolution only ever adds *non-signer* accounts, so signer resolution
never needs ALT lookups. The one version-specific detail: a `MessageV0`
carries a leading version-prefix byte (`0x80`) that legacy messages don't —
part of the signed byte range, not stripped before hashing.

Decoding depends on the actively-maintained modular Solana crates
(`solana-message` decoded via `bincode`, plus `solana-signature`,
`solana-short-vec` and `solana-sdk-ids`) rather than the `solana-sdk`
metapackage, which pulls in far more than a pure decoder needs.

## Challenge and verification

Per the EdDSA wire
mapping: `msg_hash = e = SHA512(R_enc ‖ A_enc ‖ M) mod L`, `r = R_enc` (the
first 32 B of the 64 B signature), `s` = the last 32 B, `A_enc` = the
signer's 32-byte account key (Solana pubkeys **are** Ed25519-encoded
points — no recovery step, unlike ECDSA).

### Byte order

The usual "`msg_hash`, `r`, `s` are big-endian" rule does **not** hold for EdDSA's `r` — verified against the actual consumer
(`rust/crates/worker/src/run.rs::decode_field` / `decode_point_bytes`, and
`rust/crates/curve-ops::eddsa`), not assumed:

| Field | Byte order | Why |
|---|---|---|
| `msg_hash` (the challenge `e`) | big-endian | a scalar — reversed from `curve25519-dalek`'s native little-endian before emission (`eddsa::scalar_to_be_bytes`) |
| `s` | big-endian | a scalar — same reversal |
| `r` (`R_enc`) | **native little-endian** | a compressed point encoding, not a field element — travels unreversed |
| `pubkey` (`A_enc`) | **native little-endian** | same — a compressed point encoding |

Getting this backwards silently corrupts every signature the extractor
emits (the worker's point-decompress and scalar-decode calls would either
fail outright or, worse, decode to a different value without erroring).
[`docs/reference/schemas.md`](../reference/schemas.md) carries the same
correction.

Verification is a genuine oracle here, not the tautology it is for
Ethereum's ECDSA-recover/verify pair: recomputing `encode(s·B) == R + e·A`
against the on-chain-declared `A` will legitimately fail if the byte-slicing
picked the wrong message boundary or signer index, so it catches real
parsing bugs. For **outer transaction signers**, a confirmed/failed block
inclusion already implies the runtime accepted (or at least processed) the
signature, so a local verify mismatch here means "our parser is wrong,"
not "this signature is fake" — halt the slot loud, matching the ethereum
extractor's halt-on-mismatch treatment of `OtherDelegation`.

That "parser bug, not bad data" reading rests on a specific,
currently-true fact about Solana's verifier, worth recording because it is
not permanent: consensus verifies transaction signatures with
`ed25519-dalek`'s **`verify_strict`**, which is *stricter* than the
extractor's cofactorless `s·B == R + e·A` + canonical-`s` check — it also
rejects small-order points. So every signer admitted into a block is a
subset of what the extractor accepts, and the fatal path cannot trip on
legitimately-included data (non-canonical `s`, non-canonical/small-order
encodings, and cofactor-only-valid signatures are all rejected by
`verify_strict` before they can become a required signer). The forward
risk: if Solana relaxes to cofactored/ZIP-215 verification
([SIMD-0376](https://simd.mixy.one/simd/0376-verify-strict/)), torsion-tainted
signatures could become validly includable that this cofactorless check
rejects — flipping `VerifyMismatch` from a bug-detector into a permanent
per-epoch stall (resume re-walks the same tx). If that feature gate
activates, revisit the halt-vs-skip decision here (the precompile path's
skip-and-count is the ready alternative).

For **Ed25519 precompile signatures** the local verify is the sole acceptance
gate, and the extractor must tolerate *failed* precompiles. Since
[SIMD-0159](https://github.com/solana-foundation/solana-improvement-documents/blob/main/proposals/0159-relax-precompile-failure-constraint.md)
(feature active epoch 760) a precompile that fails on-chain verification is
**committed as a failed transaction** instead of being dropped, so the archive
contains ed25519 precompile instructions whose offsets don't even resolve — e.g.
a transaction producer's off-by-one that makes the instruction self-reference its
own 16-byte header (real case: mainnet slot 345636279, tx 1776). Transaction
success is therefore neither necessary nor consulted: the extractor does not read
`tx.meta`, and it never guesses a producer's intended index (that would be a
forbidden heuristic that mis-attributes every legitimate cross-instruction
reference). There are two non-fatal outcomes, both counted, neither aborting the
epoch:

- **Offsets don't resolve** (out of range / missing referenced instruction /
  truncated header or table) → a *failed precompile*; the entry is skipped and
  counted in `solana_extractor_precompile_invalid_total`. Resolution stays strict
  and matches agave exactly, and it is per-entry: every other resolvable entry of
  the same instruction, before or after the failing one, is still emitted and
  goes through the local verify below (agave verifies entries in order, so the
  earlier ones were consensus-verified before the failing one).
- **Offsets resolve but the signature fails** the local `encode(s·B) == R + e·A`
  check → not real biased-nonce material (garbage input, or a message/pubkey offset
  resolved incorrectly); dropped and counted in
  `solana_extractor_precompile_verify_failed_total`.

Both counters carry a nonzero *legitimate* baseline post-SIMD-0159, so a parser
regression surfaces as a rate *above* baseline (backed by the crate's
`precompile.rs` real-transaction regression test), not as any nonzero value.

The challenge/verify math (SHA-512 + mod-`L` reduction + Edwards scalar
multiplication) lives in the shared `extractor_common::eddsa` module (promoted
verbatim from what cardano and solana each carried privately) rather than taken
as a path dependency on `rust/crates/curve-ops::eddsa` (which already exports
equivalent `challenge()` / `scalar_mul_base_encoded()` helpers for the
attack side) — **the extractor crate still stays isolated from `rust/`**: it
depends only on `schemas/gen/rust` plus its two sibling extractor crates
(`extractor-common`, `extractor-ratelimit`), never on the attack plane. Both
implementations delegate to the same audited backend (`curve25519-dalek`),
so this is ~20 lines of shared glue, not of any cryptographic
primitive.

## Vote transactions

Validator vote transactions are structurally ordinary transactions signed
by the vote account's authorized-voter Ed25519 key — no separate code path,
they fall out of the outer-signer extraction above. They are **included**,
not filtered: the repo's standing rule is to never prune on a guessed
(non-)vulnerability, and a compromised validator identity key would be
among the highest-value recoveries this pipeline could produce. Low
cardinality (roughly one to two thousand active validators) with very high
per-key signature count (near one per slot) — a distinctly different key
shape than app/wallet traffic, worth keeping in mind when reading recovery
statistics for this source.

## Ed25519 precompile signatures

Solana's native `Ed25519SigVerify111111111111111111111111111` program lets a
transaction embed arbitrary extra Ed25519 signatures as instruction data —
used for verifying off-chain-signed messages on-chain (oracle feeds,
cross-chain bridges, generic app-level signing). The instruction data
encodes a table of offsets: for each entry, where to find the signature,
the pubkey, and the message, each either in the current instruction or
another instruction in the same transaction. Unlike outer-tx signers, the
referenced pubkey need not be a Solana account of any kind — it can be any
32 bytes the instruction data names, so this is a genuinely distinct
signature population from outer-tx signers, not a subset of it.

## Mapping to the Bundle proto

| Bundle field | Source |
|---|---|
| `pubkey` | `A_enc` — the signer account key (outer/vote) or the precompile-declared pubkey, 32 B, no encoding change needed |
| `curve` | `CURVE_EDWARDS25519` |
| `algo` | `ALGO_EDDSA` |
| `source` | `solana`; mainnet-beta only — Old Faithful does not archive devnet/testnet |
| `pubkey_metadata` | empty |
| `signatures[].msg_hash` | the precomputed challenge `e` (32 B) |
| `signatures[].r / s` | `R_enc` / `s` (32 B each) |
| `signatures[].eddsa_nonce_hash` | the k=h dropped-prefix nonce candidate `SHA512(M) mod L`, big-endian (32 B) |
| `signatures[].metadata` | grammar below |

Per-signature metadata (single-letter keys to bound Postgres `jsonb`
overhead):

| Key | Value | Present when | Purpose |
|---|---|---|---|
| `t` | tx signature, lowercase hex | always | source-tx traceability |
| `s` | slot, decimal | always | temporal ordering |
| `m` | the signed message `M`, lowercase hex | always | required for every EdDSA signature; ingest recomputes `e` and `eddsa_nonce_hash` from it |
| `k` | `"v"` (vote) or `"p"` (precompile) | only when not an ordinary outer-tx signer | kind discriminator, presence-as-signal (mirrors ethereum's `a` convention) |
| `i` | instruction index, decimal | only `k = "p"` | which instruction carried the precompile entry |

`source = "solana"` for `normalized`: **false** — EdDSA sources fold no
low-s / even-Y convention.

## Scheduling

This extractor submits as a plain live stream — every slot, `SubmitStream` —
the same as bitcoin/ethereum, with **no bulk mode**. There is
no separate bulk submission mode anywhere in the tree: the old
`suppress_hnp_scheduling` split was removed
once the per-source
targeting gate (default-off) subsumed its only job — guarding the attack outbox
against a flood from an unconfigured source. Every source, Solana included, now
submits the same way and is gated identically by targeting.

That said, the targeting gate does not bound write *volume* once a source
is enabled, and Solana is likely the highest per-slot signature volume of
any source in the tree. Watch a from-genesis `solana` catch-up when enabling
attack targeting: the volume lands in `bn.pending_schedule` and the
`bn-schedule-dispatch` worker, which backpressures on its capacity gate
(`BN_SCHEDULE_CAP_GATE_MSGS`), so a from-genesis Solana catch-up can outrun
scheduling (see step 2a of the bring-up below).

## Sampling

Solana's total signature volume (~120B and growing) makes ingesting
everything infeasible without deliberately sampling a representative
subset. Two independent,
composable controls:

- **`--min-epoch` / `--max-epoch` (both optional) + `--stride`** bound
  *which epochs* this invocation ever fetches at all. Omitting both bounds
  processes every epoch from the start onward — the perpetual-catch-up
  default, unchanged. `--stride N` processes every Nth epoch within
  `[min_epoch, max_epoch]` (default 1: every epoch); a skipped epoch is
  never fetched from Old Faithful at all, not fetched then discarded.
  Setting `--max-epoch` makes the run exit after that epoch rather than
  continuing to poll for a new frontier — mirrors the ethereum extractor's
  `--end-block`. There is deliberately no "important era" concept baked in:
  an operator wanting denser coverage of a specific window (a
  feature-activation epoch, a client-rollout window) runs a second,
  separately-configured invocation over that range instead.
- **`--max-sigs-per-key N`** stops emitting new signatures for a pubkey
  once N have been sent *this process* — the direct fix for validator
  vote-key volume (near one signature per slot per validator), since the
  scheduler already treats signatures past the largest calibrated
  breakover as unusable. The counter is in-memory only, scoped to one
  process's lifetime — an approximate, per-process-lifetime cap, not a
  persisted global guarantee, consistent with "no intermediate storage".
  Under `solana-ingest.py`, which starts one extractor process per epoch,
  that makes it a per-key, per-epoch cap.
  Independent of the epoch sampling above — the two compose (epoch
  sampling controls which epochs are visited at all; the per-key cap
  controls how much of any one key's signatures survive within those
  epochs).

## Resume contract

`progress.json` holds:

```json
{ "version": 1, "last_extracted_slot": <u64> }
```

No reorg ring buffer, unlike bitcoin/ethereum —
Old Faithful only ever serves already-archived, immutable epochs, so there
is nothing to reorg. Resume always starts at `last_extracted_slot + 1`.
Under [concurrent submission](#concurrent-submission), `last_extracted_slot`
is **not** the last slot fetched but the contiguous-prefix watermark — the
last slot whose submit, and every earlier slot's, was durably acked; a slot
still in flight or failed is a gap the watermark never passes, so resume can
never skip an unsubmitted slot. `--checkpoint-every` slots bounds how much a
crash re-walks (checkpointed each time the watermark advances by that many
slots, plus once at the end of each catch-up pass). `--resume
{auto,none,rebuild}` mirrors ethereum's contract
exactly: `auto` (default) resumes from an existing `progress.json` or
starts fresh; `none` refuses to start if one already exists (guards against
accidentally clobbering live state); `rebuild` deletes any existing file
and starts fresh.

## Progress reporting

An epoch is 432,000 slots and takes hours, so the extractor logs a progress
heartbeat every 30 s at INFO (`RUST_LOG=info`, which `scripts/solana-ingest.py`
sets for you):

```
INFO extractor_common::heartbeat: extract progress epoch=300 slot=129831889 slots=231890/432000 pct=53.7% sigs=8432 elapsed=2h04m eta=1h47m
```

| Field | Meaning |
|---|---|
| `epoch` / `slot` | the epoch being streamed, and the last *durably-confirmed* slot (the [resume watermark](#resume-contract)) — under concurrent submission it lags the fetch position |
| `slots` / `pct` | position within *this epoch's slot range* — the denominator is the range, not the block count (Solana skips slots, so not every slot has a block) |
| `sigs` | signatures submitted this process, **after** `--max-sigs-per-key` — i.e. what actually reached `bn api`, not what was parsed |
| `elapsed` | wall time since **this epoch's** window opened, not since process start |
| `eta` | linear extrapolation from the rate so far; `unknown` until the first slot lands |

Two deliberate properties, both driven by "is it stuck, or just slow?":

- **It runs on its own thread** (`extractors/common/src/heartbeat.rs`), not
  inside `run`'s block loop. `run` is fully synchronous and parks in a blocking
  per-block read (`source.rs`), so in-loop logging would go silent exactly when
  the operator most needs output. A wedged stream instead keeps printing with a
  *frozen* `slot` and `slots` count (`slots=0/432000` if it wedged before the
  first block) — that frozen number is the signal. Silence now
  only ever means the process is gone.
- **`eta=unknown` is never a number.** With no slot done there is no rate, and
  a fabricated estimate would be a guess (repo rule: fail loud, don't invent).
  The estimate is linear and self-corrects each heartbeat; per-slot cost is
  uneven, so it is an estimate, not a promise.

The heartbeat is observability only — it never influences what gets extracted,
and is distinct from `progress.json` (the on-disk [resume
anchor](#resume-contract)), which is what the ingest script's `--stall-timeout`
watchdog polls.

### Download progress (driver)

The heartbeat above covers the **extract** phase. The **download** phase — the
multi-hour CAR fetch that precedes it — is reported separately by the driver
(`scripts/solana-ingest.py`). curl's own progress meter redraws in place with
carriage returns, which `docker logs` renders as an unreadable flood (one full
meter line per redraw — tens of thousands over a 750 GB epoch), so the driver
silences it (`curl --no-progress-meter`, keeping curl's error/retry messages)
and instead logs one legible line every 30 s by stat-ing the growing partial CAR:

```
[solana-ingest 14:18:44] epoch 800: 120.5 GB / 750.0 GB (16.1%) at 52.3 MB/s, ETA 3h25m
```

`ETA` reads `unknown` until a positive rate is observed — the same "never
fabricate a number" rule as the extractor's `eta=unknown` above — so a stalled
transfer shows `0.0 MB/s, ETA unknown` rather than a bogus estimate. A completed
download logs a final `CAR download complete` line; genesis (a few MB, epoch 0
only) downloads quietly with no per-line progress.

## Concurrent submission

Each slot is one gRPC `SubmitStream` to `bn api`. `--submit-concurrency N`
(default 16) submits up to N slots in parallel from a pool of OS threads, so
their broker confirm round-trips — the dominant per-slot cost — overlap
instead of the fetch loop stalling on each ack. `N = 1` is fully serial (the
original behaviour).

Two properties make this safe:

- **The emitted signature set is identical to a serial run.** Extraction —
  verify, bundle, and the per-key cap — stays serial on the fetch thread in
  slot order; only the network submission is parallel. Transport order cannot
  change which signatures the cap admits, so the same `(key_id, r, msg_hash)`
  set lands regardless of `N`. This is a measurement pipeline, so that
  invariant is load-bearing, not incidental.
- **The resume anchor only advances across a gap-free prefix.** With parallel
  submission, acks arrive out of order. `progress.json`'s `last_extracted_slot`
  is advanced by a [contiguous-prefix watermark](#resume-contract): the slot of
  the highest fetch-sequence whose entire prefix has acked. A failed or
  still-in-flight submit is a permanent gap the watermark can never pass, so a
  crash never skips a slot that was fetched but not durably submitted. A
  rejected submit halts the run loud once the pool drains; the watermark stays
  before the gap, and resume re-walks from there (the `UNIQUE (key_id, r,
  msg_hash)` PK collapses the duplicates).

The fetch cursor (which drives epoch math and the strict-advance guard) runs
ahead of the watermark and is **never** persisted — only the watermark is.

## CLI flags

One `solana-extractor` process, config via flags or env (`--help` for the
full set). The 30 s heartbeat interval is deliberately not a flag — an epoch
takes hours, so there is no regime where it wants tuning:

| Flag | Env | Purpose |
|---|---|---|
| `--old-faithful-url` | `BN_EXTRACTOR_OLD_FAITHFUL_URL` | Old Faithful gRPC endpoint (required — see [Data source](#data-source-self-hosted-old-faithful-one-epoch-at-a-time) for what this actually points at) |
| `--bn-api-url` | `BN_API_URL` | `bn api` gRPC endpoint (required) |
| `--state-dir` | `BN_EXTRACTOR_STATE_DIR` | state root; `progress.json` lives at `<state-dir>/solana/progress.json` (default `./progress`) |
| `--resume {auto,none,rebuild}` | — | resume policy (default `auto`) |
| `--checkpoint-every N` | `BN_EXTRACTOR_CHECKPOINT_EVERY` | slots between `progress.json` flushes (default 16; must be ≥1) |
| `--submit-timeout-secs` | `BN_EXTRACTOR_SUBMIT_TIMEOUT_SECS` | per-slot `SubmitStream` timeout (default 30) |
| `--poll-interval-secs` | `BN_EXTRACTOR_POLL_INTERVAL_SECS` | idle pause between catch-up passes (default 2) |
| `--min-epoch` / `--max-epoch` | `BN_EXTRACTOR_MIN_EPOCH` / `BN_EXTRACTOR_MAX_EPOCH` | optional epoch bounds (see [Sampling](#sampling)) |
| `--stride N` | `BN_EXTRACTOR_STRIDE` | process every Nth epoch (default 1; see [Sampling](#sampling)) |
| `--max-sigs-per-key N` | `BN_EXTRACTOR_MAX_SIGS_PER_KEY` | per-process per-pubkey cap (see [Sampling](#sampling)) |
| `--submit-concurrency N` | `BN_EXTRACTOR_SUBMIT_CONCURRENCY` | slots submitted to `bn api` concurrently (default 16; must be ≥1; see [Concurrent submission](#concurrent-submission)) |
| `--max-sigs-per-sec R` | `BN_EXTRACTOR_MAX_SIGS_PER_SEC` | static submit-rate ceiling so a bulk backfill can't outrun ingest (omit for uncapped; must be >0). A **global** rate across the process, **not** per stream — it paces the single fetch thread ahead of the `--submit-concurrency` pool, so the two don't multiply (concurrency only hides confirm latency for work that already cleared the cap). Emitted signature set is unchanged. The `bn backfill --rate` analogue for the streaming producer |
| `--max-bundles-per-sec R` | `BN_EXTRACTOR_MAX_BUNDLES_PER_SEC` | static **Bundle**-rate ceiling — one token per per-key `Bundle` (= one `sig.ingest` publish), so it maps 1:1 to queue messages, where `--max-sigs-per-sec` counts individual signatures. Optional, default-off flood governor for a bulk backfill; omit for uncapped, must be >0; global per process (paces before the `--submit-concurrency` fan-out, so the two don't multiply). **Read [Sizing the bundle flood governor](#sizing-the-bundle-flood-governor) before setting it** — the same doctrine the other three extractors' pages link back to |
| `--metrics-addr` | `BN_METRICS_ADDR` | `host:port` for a Prometheus `/metrics` listener with the `solana_extractor_*` counters (precompile skips/verify failures, shared-pot state); unset (default) runs no listener; bind fails loud at startup |
| — (env only) | `BN_EXTRACTOR_SHARED_POT_URL` | optional **aggregate** flood governor across *all* extractors: point at a shared Redis token bucket (`redis://shared-pot:6379`) so the *combined* Bundle rate across every joined extractor is capped, not just this process's. Off unless set. The rate lives in the pot (seeded there), not here — no extractor carries it. Fail mode via `BN_EXTRACTOR_SHARED_POT_FAIL_MODE` (default `closed` = pause on a Redis outage, never re-flood; `open` = keep extracting uncapped). Stand up + join per `deploy/extractors/`; see [Sizing the shared pot](#sizing-the-shared-pot) |

## Sizing the bundle flood governor

`--max-bundles-per-sec` (env `BN_EXTRACTOR_MAX_BUNDLES_PER_SEC`) is an
**optional, default-off** flood governor — the streaming-producer twin of
`bn backfill --rate`, shared verbatim by the four Rust streaming extractors
(bitcoin, ethereum, cardano, solana) and, as a Go twin, by openintel; the other
extractor pages link to this section. It
exists for one situation: a **bulk historical backfill** (or a run started
while the ingest consumer is stalled) that would otherwise pile onto
`sig.ingest` faster than the ingest worker can drain it. It is **not** a
steady-state throttle, and the extractors ship with it unset.

**Unit.** One token = one `Bundle` on the wire = one `SubmitRequest` = one
`sig.ingest` publish; the cap is charged `bundles.len()` per block/slot submit,
so it governs **Bundle wire volume** (queue messages), not blocks/sec or
RPCs/sec. Empty or fully-skipped blocks cost 0 tokens and never sleep. It only
delays the fetch thread's hand-off to the submit path — never which signatures
are emitted, their order, or any per-key cap — and is **global per process**,
applied before the `--submit-concurrency` fan-out so the cap and concurrency do
not multiply.

Sizing rules (operator-safety-critical — getting this wrong throttles a healthy
fleet, which the North Star forbids):

1. **Cap only the single producer running the bulk backfill; leave live
   tip-followers uncapped.** Omitting the flag is the correct steady state.
2. **Size the cap strictly ABOVE the ingest worker's saturated drain rate,
   never below.** Measure it by driving ingest to ~100% and reading the
   **consumer's `sig.ingest` ack/consume rate at a healthy, flat-queue moment**,
   in Bundles/sec; set the cap above that number. A cap below the drain rate
   throttles a healthy fleet.
3. **Do NOT size it from `<extractor>_bundles_submitted_total`.** That metric is
   the *producer* emit rate; during the very incident this valve is for, it
   reads the *flood* rate (above drain), so a cap sized from it does nothing —
   and it is circular ("cap the producer at whatever the producer is already
   doing"). Size from the **consumer** drain rate (rule 2).
4. **If a backfill wants more throughput than one ingest worker can drain, scale
   the ingest worker (add competing consumers) — do NOT lower the cap.** A
   bottleneck is a defect to remove, never to throttle around.
5. Only if you must bound an aggregate across `k` simultaneous producers, give
   each `≈ D/k` (with `D` the measured drain rate) — but prefer the
   single-producer rule (1).

No value is hard-coded and none ships in any `.env.sample`/compose config;
omit ⇒ uncapped.

### Sizing the shared pot

The shared pot is the **aggregate** twin of the per-process cap. When a backfill
spans **several producers at once** (bitcoin + ethereum + cardano
+ solana + gnosis all re-scanning), rule 5's static `≈ D/k` per producer is
awkward — it strands capacity when one producer is idle and needs re-tuning as
producers come and go. The **shared pot** replaces it with one Redis token bucket
that all joined extractors draw from, so the *aggregate* emission is capped at a
single number and slack flows to whoever is busy. It is the same doctrine one
level up: default-OFF. But the pot's rate is **not static** — a **dynamic
controller** drives it to the true sustainable whole-fleet drain, closing
the loop on the live `sig.ingest` ready-depth + drain rate instead of a hand-tuned
constant. You configure the **bounds + setpoint** it operates within, not a rate:
`RATE_FLOOR` (a capacity-level hold value, held on a signals outage — never a small
"conservative" number), `RATE_CEILING` (the emission ceiling, above capacity but
well under the level that stresses the broker), `Q_TARGET` (a positive ready-depth
backlog `≥ 2·PREFETCH`, where `PREFETCH` (`BN_POT_CONTROLLER_PREFETCH`, default `256` =
ingest-concurrency `32` × slotCapacity `8`) is the ingest pool's prefetch — so the pool
never idles; the controller refuses to start below it), and `Q_HIGHWATER` (the hard-cut
depth protecting the 50 GiB disk cap). All four are required `BN_POT_CONTROLLER_*`
variables in the pot's `.env`.
Size them by rules 2–4 applied to the whole-fleet drain, measuring capacity by the
*plateau* method (raise emit until the drain stops rising), never from a producer
emit metric — and scale ingest rather than lower the pot. If the controller pins at
`RATE_CEILING`, that is the single-process `bn-ingest-worker` saturating: the fix is
to scale ingest (partition `ingest_seq` + competing consumers), not to raise the cap.

Each extractor joins with **one env var**, `BN_EXTRACTOR_SHARED_POT_URL`
(`redis://shared-pot:6379`); the rate lives only in the pot's Redis (written by the
controller), so the producers cannot disagree on it. Fail mode defaults to **closed** — if the
pot's Redis is unreachable or unseeded, a joined extractor **pauses** (blocks +
retries) rather than removing the cap, so it never re-floods; set
`BN_EXTRACTOR_SHARED_POT_FAIL_MODE=open` to keep extracting uncapped through an
outage instead (pair with a per-process `--max-bundles-per-sec` floor). When both
the per-process cap and the pot are set, the effective ceiling is the **min** of
the two. Stand-up, cutover, and the `deploy/extractors/shared-pot` service are in
`deploy/extractors/README.md`.

## Production runbook: greenfield to running attacks

This walks a fresh deployment from zero data to real, scheduled attack
attempts against Solana signatures. The per-epoch download → index → serve →
extract → delete cycle is automated by
[`scripts/solana-ingest.py`](../../scripts/solana-ingest.py); steps 0-1 below
are that script. Step 2 is the part that still needs a human decision — read
it before assuming `bn target enable --source solana ...` will do anything.

### 0. One-time setup

For the **docker-compose deployment** (the default) the
`solana-extractor` image builds both binaries itself — `faithful-cli` (pinned
`rpcpool/yellowstone-faithful` revision, `make compile`d in a Go build stage) and
the release `solana-extractor` (Rust stage) — so there is nothing to build by
hand. You only register the `solana` source once (idempotent; needs the
controller stack up):

```sh
docker compose --profile controller run --rm bn-migrate \
  register-source --name solana --no-normalized \
  --description "Solana mainnet (Old Faithful epoch archives)"
```

For a **host / non-container run**, `./scripts/solana-ingest.py setup` does all
three at once — builds `faithful-cli` into `./solana-tools/` (needs a Go
toolchain; it clones the current upstream default branch, not the image's pinned
`FAITHFUL_REF`), builds the release `solana-extractor`, and registers the source.
Re-runnable; `--force` rebuilds `faithful-cli`. There is no published Rust client
or prebuilt binary for `faithful-cli`, so it is built from source and reused per
epoch; re-sync the pin against upstream periodically (see
[Dependencies](#dependencies) re: the vendored proto needing the same care).

### 1. Deploy the service and schedule epochs

The extractor runs from the committed `deploy/extractors/solana/` project, mirroring
the other extractors — it joins the controller's docker network (`${CONTROLLER_NETWORK}`)
to submit to the local `bn-api:50051` and to expose `/metrics` for the controller
Prometheus, and stays up under `restart: unless-stopped`. Which epochs it fetches is a
tiny **sqlite schedule** (`schedule.db` on the `/state` bind, `${SOLANA_STATE_DIR}`), fed
at runtime; the driver never re-derives the set from CLI flags.

```sh
# host prep, once (if the data dir is root-owned): create the storage owned by
# the uid the container runs as (SOLANA_UID, default 1000).
sudo mkdir -p /srv/biased-nonces/data/solana/scratch /srv/biased-nonces/data/solana/state && sudo chown -R 1000:1000 /srv/biased-nonces/data/solana

# build + start its own compose project (copy .env.sample -> .env first:
# SOLANA_SCRATCH_DIR, SOLANA_STATE_DIR, CONTROLLER_NETWORK, …)
cd deploy/extractors/solana
cp .env.sample .env
docker compose -p solana-extractor up -d --build

# enqueue epochs, and check progress — both hit the same schedule.db
docker compose -p solana-extractor exec solana-extractor schedule-epochs 800,900,1000
docker compose -p solana-extractor exec solana-extractor progress
```

The db is **created empty** on first start; populate it with `schedule-epochs`
(idempotent — a `done` epoch is never resurrected, an already-scheduled one
untouched). `progress` prints the done/scheduled lists.

`run` (the container's command; the committed compose file also passes
`--max-sigs-per-key 1000 --submit-concurrency 4`) processes the **lowest scheduled epoch
first**: it HEADs the CAR, checks disk headroom, downloads the CAR (+ genesis for
epoch 0), indexes it, serves it via a local `faithful-cli rpc` on `127.0.0.1`,
runs `solana-extractor` bounded to exactly that epoch, and — **only on the
extractor exiting cleanly** — marks the epoch `done` in the schedule and deletes
the CAR + indexes. To keep the extractor from idling on a multi-hour download,
the **next** scheduled epoch's download + index runs in the background while the
current one is served, so there is always one epoch on deck; peak transient disk
therefore holds **two** epochs at once (plan headroom off the real 4.3 GB → 800+
GB per-epoch range, i.e. up to ~2×; see
[Data source](#data-source-self-hosted-old-faithful-one-epoch-at-a-time)). When
the schedule drains it does **not** exit — it idle-polls (`--idle-poll-interval`,
default 60 s) so `schedule-epochs` can feed it live.

**429 / 404.** Old Faithful's HTTP 429 (its undocumented per-IP rate limit, sent
with no `Retry-After`) is retried rather than treated as fatal: the availability
HEAD and the CAR download back off exponentially (10 s → 120 s cap) and retry
indefinitely, logging each wait. (The extractor's bn-api submit path
retries its own transient transport failures too — see the per-slot flow's
`SubmitStream` step above.) A **404 (epoch not yet archived) is
not fatal and not a frontier** — a schedule may name a future epoch — so `run`
leaves it `scheduled`, idles `--idle-poll-interval`, and retries that same epoch
later (Old Faithful archives contiguously from 0, so a 404 on the lowest
scheduled epoch means nothing higher is ready either).

**State.** `--scratch-dir` (`/scratch`, the disposable `${SOLANA_SCRATCH_DIR}` bind) holds the
per-epoch CAR + indexes — including `faithful-cli`'s tens-of-GB transient
index-build scratch, pinned here (`--tmp-dir`) rather than the small system
`/tmp` a large epoch would overflow. `--state-dir` (`/state`, default
`$BN_EXTRACTOR_STATE_DIR`) holds `schedule.db` plus each epoch's own
`progress.json` resume anchor. A crash mid-epoch leaves the CAR and, if indexing
had finished, a complete index set in `--scratch-dir` — a re-run reuses both (a
size-matched CAR skips the multi-hour download; an index dir carrying the
`.index-complete` marker with all five files present skips the ~1.5 h index
build) and the extractor resumes from its `progress.json` watermark; only a
partially-built index (no marker) is discarded and rebuilt. Because completion
lives in `schedule.db`, an already-`done` epoch is simply never re-selected
(`bn.signatures`' `UNIQUE (key_id, r, msg_hash)` also dedups any overlap). The
extractor submits to `--bn-api-url` (default `$BN_API_URL`, which the compose
project sets to `http://bn-api:50051`, else `http://127.0.0.1:50051`).

**Metrics.** The driver serves Prometheus schedule gauges on `--metrics-addr`
(`$BN_METRICS_ADDR`, default `0.0.0.0:9100`) — `solana_ingest_epochs_done`,
`solana_ingest_epochs_scheduled`, `solana_ingest_current_epoch` (−1 when idle),
`solana_ingest_epochs_completed_total`. The driver does not enable the per-epoch
Rust `solana-extractor`'s own `--metrics-addr` listener (it strips `BN_METRICS_ADDR`
from the extractor's environment), so the `solana_extractor_*` counters are not
served in this deployment and per-signature throughput is read on the ingest
side (by source); see [observability](../reference/observability.md).

**Failure policy** (this repo's fail-loud rule): any step failure aborts the run
loud — a non-zero extractor exit (a `VerifyMismatch` **parser bug**, not bad data;
a bn-api bundle rejection; a bn-api outage outlasting the submit retries) stops
rather than silently skipping the epoch (and the epoch is NOT marked done, so a
fixed re-run retries it); insufficient disk stops rather
than overfilling the volume; a wedged extractor (frozen watermark) is killed
after `--stall-timeout` (default 1 h) — the extractor's own 30 s
[progress heartbeat](#progress-reporting) shows *why* it wedged and how far it
got. Note one consequence of the schedule model: the lowest scheduled epoch is
processed first, so a persistently-failing epoch blocks the queue behind it until
fixed. `--help` lists the remaining tuning flags (`--min-free-gb`,
`--serve-ready-timeout`, `--max-sigs-per-key`, `--submit-concurrency`,
`--max-sigs-per-sec` — a static submit-rate ceiling so a bulk backfill can't
flood ingest ([sizing doctrine](#sizing-the-bundle-flood-governor)) —
`--checkpoint-every`, ports); add them via a compose `command:` override that
repeats the base flags. The driver has no `--max-bundles-per-sec`; set
`BN_EXTRACTOR_MAX_BUNDLES_PER_SEC` (or `BN_EXTRACTOR_SHARED_POT_URL`) in the
service environment instead — the extractor inherits the driver's environment.

For a **host / non-container run** the driver runs directly the same way — the
subcommands are identical, sharing one `--state-dir`:

```sh
./scripts/solana-ingest.py schedule-epochs 800,900 --state-dir ./solana-extractor-state
./scripts/solana-ingest.py run --scratch-dir /mnt/big --state-dir ./solana-extractor-state
```

### 2. Before enabling attack targeting: two things to confirm

Two things are worth confirming before `bn target enable --source solana ...`.
Neither is something this
doc can settle with a guessed value — both need a decision or a real
measurement from whoever operates this.

**a. Confirm the dispatcher's capacity-gate backpressure holds under Solana's volume.**
Solana is likely the highest per-slot signature volume of any source in the
tree, and the targeting gate does not bound write *volume* once a source is
enabled. Scheduling is decoupled into the standalone `bn-schedule-dispatch` worker
draining the deduped `bn.pending_schedule`, and the producer backpressures on
a capacity gate (`BN_SCHEDULE_CAP_GATE_MSGS`) rather than growing a table
without bound. A from-genesis Solana catch-up can still outrun scheduling, but
it backpressures instead of flooding — a throughput matter to watch, not a
blocking gap.

**b. Confirm the deployed `EDWARDS25519` / `EDWARDS448` calibration is production-grade.**
The deployed config (`BN_ATTACK_PARAMS_SOURCE=config`, the default per
`docker-compose.yaml`) now carries `EDWARDS25519` and `EDWARDS448` entries
alongside `SECP256K1` (and the P-256/384/521 curves), so the scheduler will
produce jobs for an Edwards source. This matters because
`internal/params.Config.Feasible` returns no cells at all for an uncalibrated
curve, silently — `bn target enable` would succeed and `bn.attack_targeting`
would show `enabled = true`, yet the scheduler would never produce a single
job, at any signature count, until a real entry exists. Before pointing a
production catch-up at these cells, confirm the checked-in Edwards values are
real calibrations rather than placeholder/verification numbers. (The smoke
test's 16 real attempts used `BN_ATTACK_PARAMS_SOURCE=tuned` seeded from a
checked-in *test* fixture — `internal/seed/testdata/attack_params.verify-envelope.jsonl`
— which proves the wiring works end to end, but its `signature_count: 4/8`
cells are calibration for verifying the pipeline, not real production
feasibility numbers, and should not be copied into production config
as-is.)

Generate a real calibration via `tools calibrate` — build via `pixi run
cargo-build` first (needed for the `lattice-ffi` FFI build's
`CONDA_PREFIX` requirement; a plain `cargo build`/`cargo run` will fail on
this crate):

```sh
pixi run cargo-build
./rust/target/*/tools calibrate \
  --algo EDDSA --curve edwards25519 --no-normalized \
  --min-bias 6 --reduction bkz --block-size 20 \
  --out edwards25519-calibration.jsonl
```

EdDSA is raw-only — `--normalized` is rejected outright; omit `--curve` to
calibrate both `edwards25519` and `edwards448` in one run. `--curve` takes
the **lowercase** form here (`edwards25519`/`edwards448`), unlike the JSON
config's uppercase keys below. `--min-bias 6` and `--reduction bkz
--block-size 20` mirror the existing `SECP256K1`/`ECDSA`/`SCHNORR`
entries' precedent already in `config/attack-params.json` — this doc is
citing that as precedent, not asserting it's the correct choice for
Ed25519's actual cost curve; that judgment call belongs to whoever runs
the calibration. See [`docs/reference/calibrate.md`](../reference/calibrate.md)
and [`docs/reference/runbook.md`](../reference/runbook.md) for the full
flag reference — this is the first EdDSA/Edwards example either doc will
have.

The JSONL output does not share `config/attack-params.json`'s nested
shape and must be hand-converted: each record's `(bias_type,
bias_position)` maps onto the config's `end.<class>` / `offset.{zero,common}`
keys (`zero_prefix`, `common_suffix`, etc. — the `_normalized` variants
don't apply, since EdDSA is raw-only), paired with the `--min-bias` value
used for that run (the JSONL doesn't carry `min_bias` back out — it's the
input, not the output). The config's curve/algo keys are **uppercase**
regardless of the CLI's lowercase (`EDWARDS25519`, `EDWARDS448`, `EDDSA` —
`internal/params/vocab.go`), and Go's `Validate()` rejects an
`_normalized` end-class key under an Edwards curve, matching
the calibrator's own raw-only output.

Once (a) and (b) are confirmed, `bn target enable --source solana --type zero,common --position prefix,suffix` results in real,
scheduled, running attack attempts. Expect
those real attempts to fail against Solana's actual, correctly-deterministic
signers — a 0%-recovery outcome here is the expected, valid result, not
evidence something is broken.

## Dependencies

- `solana-message` (+ `bincode`), `solana-signature`, `solana-short-vec`,
  `solana-sdk-ids` — the modular, actively-maintained post-split Solana Rust
  crates (Anza), not the `solana-sdk` metapackage.
- `curve25519-dalek` (+ `sha2` for SHA-512) for the challenge/verify math, via
  the sibling `extractor-common` crate's `eddsa` module — the same audited
  backend `rust/crates/curve-ops::eddsa` uses, without a path dependency on it
  (see [Challenge and verification](#challenge-and-verification)).
- A **vendored** `old-faithful.proto`, copied from
  [`rpcpool/yellowstone-faithful`](https://github.com/rpcpool/yellowstone-faithful)
  at a recorded commit, compiled locally via `tonic-build` — the same
  pattern `extractors/ethereum/build.rs` uses for `ingest.proto`. There is
  no published Rust client crate for Old Faithful (unlike the separate
  "Dragon's Mouth" `yellowstone-grpc` live-streaming product, which does
  ship one) — the proto needs periodic manual re-sync against upstream,
  noted at the vendor site.
- `biased-nonces-schemas` (path dep on `schemas/gen/rust`) for the outbound
  `Bundle`/`Signature` wire format, plus the sibling `extractor-common` and
  `extractor-ratelimit` crates — no dependency on the `rust/` attack plane.

## Out of scope

- **Devnet / testnet.** Old Faithful archives mainnet-beta only.
- **Retaining the CAR archive.** The whole archive, or even a large
  trailing window of it, is explicitly not what the one-epoch-at-a-time
  cycle above does — see
  [Data source](#data-source-self-hosted-old-faithful-one-epoch-at-a-time).
  Persistently mirroring Old Faithful's archive would be a different,
  larger infrastructure commitment than this extractor is scoped for.
- **A true live tap** (hosted RPC provider, or `yellowstone-grpc`
  "Dragon's Mouth"). Would close the permanent 2-4 day lag but is a
  separate extractor, not a mode of this one.
