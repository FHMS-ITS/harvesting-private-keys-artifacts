# Bitcoin extractor

> Streaming-only: signatures flow `block → process_block → SubmitStream`.
> Working-set state (UTXO snapshot, progress marker, orphan diagnostic
> JSONL) is local. The process runs perpetually — it catches up to the
> chain tip, then follows new blocks as they arrive (see
> [Per-process operation](#per-process-operation-perpetual-tip-follow)).

Full-chain Rust scanner that classifies every signed input across all
script types, recovers the verifying pubkey, and ships every attributed
signature into the `bn api` `IngestService` as a `Bundle`. Covers both
ECDSA and BIP340 Schnorr on secp256k1; the recovered Q is already in
the form `Bundle.pubkey` expects (compressed SEC1 / x-only), so the
producer-normalisation rule from
[extractors/overview.md](overview.md#the-dedup-contract) is a no-op for this extractor.

## How the bytes flow

| | |
|---|---|
| Source code | [`extractors/bitcoin/`](../../extractors/bitcoin/) |
| Input | `bitcoind` JSON-RPC (`getblockhash`, `getblockchaininfo`) + REST (`/rest/block/<hash>.bin`, `/rest/tx/<txid>.bin`) for raw consensus bytes. The node must run with `-rest=1`; `/rest/tx` serves confirmed transactions only with `-txindex=1`, which the prevout prefetch needs whenever the local UTXO set lacks an input (e.g. a run started above genesis without a checkpoint) |
| Algo / curve | ECDSA and Schnorr (BIP340), both on secp256k1 |
| Output | every attributed signature streamed to `bn api` via gRPC `SubmitStream`, one stream per block. Diagnostic orphans recorded locally in JSONL. |

Per-block flow:

1. Fetch canonical block hashes via batched JSON-RPC.
2. REST-fetch each block + any missing prevouts (rayon-parallel within a chunk).
3. Sequential UTXO walk in declared tx order.
4. Rayon-parallel attribution: classify → sighash → verify.
5. **Enqueue the block to the submit pool** ([`src/submit_pool.rs`](../../extractors/bitcoin/src/submit_pool.rs)),
   write that block's orphans to the local JSONL, and advance the in-memory
   `last_completed`. `--submit-workers` (default **4**) worker threads each run
   one `SubmitStream` call — the per-block durability boundary — concurrently, so
   the submit round-trip overlaps the next block's attribution instead of stalling
   it (see **Concurrent submit** below).
6. Every `--checkpoint-every` blocks (and at end): **drain the submit pool**
   (block until every enqueued block is acked — the checkpoint's durability
   barrier), flush orphans, write the bincode UTXO snapshot, and atomically
   rewrite `progress.json` with `last_checkpointed_height = current height`. A
   worker submit failure surfaces at this drain (or the next enqueue) and halts
   the run **before** the checkpoint, so `last_checkpointed_height` never advances
   past an unacked block.

## Classification & sighash

`src/classify.rs` + `src/attribute.rs` route by prevout script type and
compute the correct sighash per consensus rules:

- P2TR key-path / script-path → Schnorr, BIP341 sighash (script-path
  enumerates `OP_CODESEPARATOR` positions).
- P2WPKH / P2WSH, native or P2SH-nested → ECDSA, BIP143 sighash.
- P2PKH / P2PK / bare-multisig / plain P2SH → ECDSA, legacy sighash.

For each signature, candidate pubkeys gathered from the script/witness
are tried against the computed sighash; the first that verifies is
emitted (uncompressed ECDSA keys are canonicalised to compressed).
Non-verifying inputs become local `OrphanRecord`s with full diagnostic
hex. The orphan taxonomy splits into four root causes — intrinsic (the
chain data alone is insufficient to recover Q), scope-gap (the scanner
doesn't implement non-`0xc0` tapscript leaf versions, unknown SegWit
versions ≥ 2, etc.), wire-malformed (sig bytes that don't even parse),
and bug (`missing_prevout` / `sighash_error` are zero on a clean run).

## Mapping to the pipeline

| Bundle field | Source |
|---|---|
| `pubkey` | the canonicalised `q` (compressed 33B / x-only 32B) emitted by attribution |
| `curve` | [`CURVE_SECP256K1`](../reference/constants.md) |
| `algo` | [`ALGO_ECDSA` or `ALGO_SCHNORR`](../reference/constants.md) per `SigRecord.algo` (typed enum, not a string) |
| `source` | the `--source` value (e.g. `bitcoin`), registered `normalized = true` |
| `pubkey_metadata` | none |
| `signatures[].msg_hash` | `h`, the 32B BIP341/BIP143/legacy/FORKID sighash (already at curve width, so `bits2int(h)` is identity — see [extractors/overview.md](overview.md) and [../math.md](../math.md)) |
| `signatures[].r/s` | `r` / `s` (32B each, big-endian) |
| `signatures[].metadata` | `{txid, blk, sp, ht}` as a string map (`txid` is hex in internal byte order, i.e. byte-reversed relative to the usual display txid; the orphan JSONL uses the display form) |

Signatures group into `Bundle`s by `(pubkey, algo)` per block. The store
deduplicates across bundles, so the scanner re-submits freely on resume;
see the dedup contract in [extractors/overview.md](overview.md).

## Resume contract

`progress.json` carries the resume cursor — `last_checkpointed_height`,
the height of the on-disk UTXO snapshot — plus the serialised
`reorg_buffer` (the ring of recent `(height, block_hash)` entries; see
[Reorg handling](#reorg-handling)). Resume always starts at
`last_checkpointed_height + 1`. Blocks submitted between the previous
run's last checkpoint and a crash get re-submitted; the store's
`UNIQUE (key_id, r, msg_hash)` PK absorbs the duplicates
([extractors/overview.md](overview.md)).

The `reorg_buffer` field is additive (`#[serde(default)]`): a pre-reorg
`progress.json` that predates the field still loads (deserialising to an
empty buffer, which the resume path re-seeds at `--reorg-window`), so
upgrading does **not** force an expensive genesis rescan. The file format
version stays `1` because this is a non-breaking shape change.

`--resume` modes: `auto` (default, load checkpoint + progress and
continue); `none` (refuse to start if any prior checkpoint or progress
file exists); `rebuild` (delete prior local state and start fresh).
The append-only orphan JSONL is allowed to extend across runs and is
not part of the refuse-set.

## Per-process operation (perpetual tip-follow)

The scanner runs as a long-lived process, mirroring the ethereum extractor's
run-cycle → sleep-at-tip loop
([`src/tip_follow.rs`](../../extractors/bitcoin/src/tip_follow.rs),
`run_loop` / `run_one_cycle`; a `BlockSource` trait
([`src/block_source.rs`](../../extractors/bitcoin/src/block_source.rs)) seams
the RPC so the loop is driven by a fake in tests):

1. **Catch up.** Each cycle re-reads the current tip (`getblockchaininfo`)
   and extracts every block from the resume cursor up to that tip,
   checkpointing every `--checkpoint-every` blocks.
2. **Follow.** When the cursor reaches the tip (`CycleOutcome::AtTip`), the
   process sleeps `--poll-interval-secs` (default **30 s**) and re-checks.
   Bitcoin targets ~600 s/block, so a 30 s poll bounds tip-detection latency
   to ≤ 30 s — negligible against the block cadence — while costing only ~2
   idle `getblockchaininfo` RPCs per minute. With `--end-height` set, the
   run exits as soon as it has extracted that height: a finite range at or
   below the tip runs once and exits without sleeping, preserving the
   one-shot behaviour for backfills and tests.
3. **No finality lag.** Blocks are extracted **at the tip**, not `k`-deep.
   Every observed signature is real biased-nonce material regardless of
   whether its block stays canonical, so nothing is delayed for confirmation
   depth.
4. **Reorg sweep.** Before extracting any new chain each cycle, the loop
   re-checks the ring buffer of the last `K` canonical `(height, block_hash)`
   entries (`--reorg-window`, default **100**). It refetches the current
   canonical hash for the buffered height range in one batched, **hash-only**
   `getblockhash` ([`RpcClient::batch_blockhashes`](../../extractors/bitcoin/src/rpc.rs))
   — no full-block fetch — and compares against the buffered hashes. See
   [Reorg handling](#reorg-handling) below.

**Clean shutdown.** `SIGINT` sets a shutdown flag (an `AtomicBool` flipped by
a `tokio::signal` handler) that is checked between chunks and during the poll
sleep — an interruptible sleep polling on a ~100 ms tick, so the process reacts
within ~100 ms even under the 30 s poll interval. On shutdown it flushes a
final checkpoint and exits cleanly; relaunch resumes at
`last_checkpointed_height + 1` (see [Resume contract](#resume-contract)) — no
signatures are lost and already-checkpointed blocks are not re-scanned.

### Concurrent submit (`--submit-workers`)

The per-block submit is a synchronous gRPC round-trip to `bn api`. Run serially
(one worker) it **blocks the driver**: while a block's `SubmitStream` is in
flight (~170 ms on the live backfill, latency-bound — the server is near-idle),
the rayon attribution pool sits idle, capping throughput at ~1/round-trip and
leaving the box mostly unused.

`--submit-workers N` (env `BN_EXTRACTOR_SUBMIT_WORKERS`, default **4**, must be
> 0) fans the submit across `N` worker threads
([`src/submit_pool.rs`](../../extractors/bitcoin/src/submit_pool.rs), a
`PooledSink`): the driver enqueues each attributed block onto a bounded channel
and immediately moves to the next block's attribution, while up to `N` submits
run concurrently. That overlaps the round-trip with attribution, making the
driver attribution-bound (~4× at N=4; 4–8 gives headroom). It is a **speed
knob, not a throttle** — the submit is latency-bound and the ingest side has
ample headroom. Set `N=1` for the old strictly-sequential behaviour.

Durability is unchanged: the driver drains the pool before every checkpoint (and
at shutdown / cycle start), so a checkpoint at height `H` still means every block
`≤ H` is durably acked; a worker error halts the run before the checkpoint. Do
**not** combine a high `--submit-workers` with `--max-bundles-per-sec` — the
rate cap is a single process-global pacer, so it serializes the workers and
collapses the concurrency (that is the intended meaning of a global cap).

### Rate-limiting the submit path (`--max-bundles-per-sec`)

`--max-bundles-per-sec R` (env `BN_EXTRACTOR_MAX_BUNDLES_PER_SEC`) is an
optional, default-off flood governor: it caps the Bundles submitted to `bn api`
per second — one token per per-key `Bundle` (= one `sig.ingest` publish) — so a
bulk 0→tip re-scan can't outrun the ingest worker's drain rate. Omit for
uncapped (the correct steady state for a live tip-follow); must be > 0. It only
delays the submit workers' sends to `bn api`, never which signatures are
emitted or their order. **Size it only per the shared doctrine** — cap just the
one backfilling producer, size the cap above the ingest drain rate (never from
the producer's own submit metric), and scale the ingest worker rather than
lowering the cap: see
[Sizing the bundle flood governor](solana.md#sizing-the-bundle-flood-governor).

The **shared pot** extends this across all extractors at once: setting
`BN_EXTRACTOR_SHARED_POT_URL` (`redis://shared-pot:6379`) caps the *combined*
Bundle rate of every joined extractor via one Redis token bucket, rather than a
per-process number. The aggregate rate is seeded in the pot (no extractor carries
it); fail mode defaults to **closed** — a Redis outage pauses extraction rather
than removing the cap, so it never re-floods — with
`BN_EXTRACTOR_SHARED_POT_FAIL_MODE=open` as the opt-out. Bring-up + join steps are
in `deploy/extractors/README.md`; sizing follows
[Sizing the shared pot](solana.md#sizing-the-shared-pot).

### Skipping already-ingested signatures (`--skip-set`)

For a full 0→tip **re-scan** of a chain whose corpus is already largely ingested
(e.g. the single-sig backfill), most emitted signatures would
land as **ingest dedup no-ops** — each still paying a full per-bundle
`ApplyIngest` round-trip at the single-process ingest worker. `--skip-set <path>`
avoids that: it loads an exact set of already-ingested signature identities
(built offline by `bn build-skip-set` from the backfilled corpus msgpack) and
**drops** any attributed signature already in the set **before the gRPC sink**,
so bn-api only sees genuinely-new signatures.

- The identity is `SHA-256(Q ‖ r ‖ msg_hash)[:16]` — byte-identical to the Go
  builder ([`internal/skipset`](../../internal/skipset)); a cross-language golden
  vector guards the two against drift.
- The set is **exact** (a sorted, mmap-searched array), never a Bloom filter: a
  false positive would silently drop a genuinely-new single-sig key (an attack
  target). A signature not in the set is always emitted — the ingest worker still
  dedups structurally,
  so the
  skip-set only *removes redundant work*, it can never lose a signature.
- **Fail-loud:** a missing/corrupt/foreign set-file aborts at startup rather than
  silently running unfiltered. Omitting the flag submits every attributed
  signature (unchanged behaviour). The exit log reports `skip_set_dropped` vs
  `submitted` (the skip rate).

### Reorg handling

The follow loop implements a
ring-buffer sweep — a full per-cycle refresh of every buffered hash
(`find_divergence`); the ethereum extractor shares the same `RingBuffer` but
re-verifies it with a cheaper O(1) top-of-buffer check (see its
[reorg model](ethereum.md#reorg-model)). Either way a reorg does not silently
drop the canonical replacement's signatures:

- **Ring buffer.** Every extracted block pushes its `(height, block_hash)`
  into a fixed-capacity ring of the last `K` entries (the shared generic
  [`extractor_common::reorg`](../../extractors/common/src/reorg.rs)
  `RingBuffer<u32, BlockHash>`). `K` is
  `--reorg-window` (default **100** — see below) and is persisted **inline in
  `progress.json`**, so the sweep survives a restart.
- **Per-cycle sweep.** Each cycle, before extracting new chain, the loop
  refetches the current canonical hash for the buffered height range in one
  batched **hash-only** `getblockhash` and calls `find_divergence`, which
  returns the **lowest** buffered height whose canonical hash now differs (or
  is absent because the chain got shorter). The upper end of the refetch range
  is clamped to the current tip, so a shortening reorg never queries a height
  above the tip.
- **Additive re-extraction.** On a divergence at height `d`, the loop rewinds
  the cursor to `d − 1`, truncates the ring from `d` up, and re-extracts the
  canonical chain from `d` to tip — re-pushing the replacement hashes as it
  goes. It **never deletes** previously-emitted (now-orphaned) signatures: an
  orphaned-fork signature is still real biased-nonce material. Identical
  re-emissions collapse on the store's `UNIQUE (key_id, r, msg_hash)` PK;
  distinct
  fork content lands as additional rows. There is no client-side deletion —
  dedup is the store's job. A reorg also forces a checkpoint at the first
  re-extracted block so the corrected cursor + buffer + UTXO snapshot are
  persisted promptly.

**Why `K = 100`.** Bitcoin's proof-of-work reorgs are shallow: routine reorgs
are 1–2 blocks, and even the deepest mainnet reorg on record — the March 2013
v0.7/v0.8 consensus-bug fork at ~24 blocks — sits far below this bound.
`K = 100` is the coinbase-maturity depth (a block buried 100 deep is "deeply
settled" by bitcoin's own convention), so it comfortably exceeds any realistic
reorg while the buffer stays tiny (100 × (4-byte height + 32-byte hash) ≈ 3.6 KB
of raw data, ~13 KB as pretty-printed JSON in `progress.json`). This mirrors the
ethereum extractor's "conservative slack over the finality model" framing
(mainnet `K = 128`). Raise `--reorg-window` only
for a fork with a deeper reorg model.

**Deep-reorg UTXO caveat.** Re-extraction reuses the on-disk UTXO snapshot,
which reflects the *orphaned* chain until the next checkpoint overwrites it.
For the self-funding transactions in the test corpus this is irrelevant, and
for the shallow reorgs bitcoin actually experiences the prevout-prefetch path
still resolves inputs (it fetches any prevout missing from the snapshot). A
full UTXO rollback across a reorg is not implemented; it does not affect signature *correctness* (every emitted
signature verifies against its own recovered pubkey), only the completeness of
UTXO-derived prevout values on a deep reorg.

## Metrics and observability

With `--metrics-addr host:port` (env `BN_METRICS_ADDR`, empty/unset = off) the extractor
serves a Prometheus `/metrics` endpoint — the same env var and `:9100` port the `bn-*`
services and the [cardano](cardano.md#metrics-and-observability) / [ethereum](ethereum.md#metrics-and-observability)
extractors use. The bind is **fail-loud at startup** (a bad/taken address exits immediately
rather than silently leaving Grafana without the extractor's series); the accept loop then
runs on a detached thread and never halts extraction. Every counter carries a const `chain`
label (the `--source` string), so a multi-fork deploy scraped through one target stays
separable (`bitcoin_extractor_*`):

| metric | meaning | derived panel |
|---|---|---|
| `blocks_processed_total{chain}` | canonical blocks extracted + submitted | `rate(...)` = **blocks/s** |
| `signatures_submitted_total{chain}` | signatures attributed to a pubkey and handed to the submit pool (counted before the `--skip-set` filter) | `rate(...)` = **sigs/s** |
| `bundles_submitted_total{chain}` | per-pubkey `Bundle`s submitted (one pubkey each), on ack | `rate(...)` = **keys/s** |
| `reorg_events_total{chain,depth_bucket}` | Ring-buffer divergence events | reorg rate by depth |
| `orphans_total{chain,reason}` | signed inputs that could not be attributed, by reason | orphan-rate complement to the JSONL |

`bundles_submitted_total` is a submitted-count throughput proxy: it counts a key once per
block it appears in (and once per reorg re-extraction), so it is O(1) memory, not a
distinct-key gauge. A rising `orphans_total{reason="no_candidate_verified"}` /
`{reason="invalid_hashtype"}` rate is the "wrong chain / sighash bug" signal (the metric
complement to the [zero-verified tripwire](#chain-scope-which-bitcoin-chains-this-covers)).
The **Extractors** Grafana dashboard (`deploy/grafana/dashboards/extractors.json`) graphs
keys/s, sigs/s, blocks/s, reorg events, and orphans; see
[docs/reference/observability.md](../reference/observability.md#bitcoin-extractor).

### Deployment (docker-compose project)

The extractor runs as its own `docker compose` project (`bitcoin-extractor`, built from
`Dockerfile.bitcoin-extractor`), co-located with `bitcoind` and the controller stack on the
controller host — matching the cardano/ethereum/gnosis topology. It dials `bitcoind:8332`
**in-network** (RPC + REST; `bitcoind` allows any Host, so no vhosts workaround) on bitcoind's
external network, and joins the controller's docker network (`${CONTROLLER_NETWORK}`) to submit
to the local `bn-api:50051` and to be scraped by Prometheus — its service name resolves the
committed scrape target `bitcoin-extractor:9100` with no `controller.yml` edit. Host-specific
values live in the gitignored `.env`. Operate it like the other extractors (`docker compose -p
bitcoin-extractor …`).

## Prerequisites

Register the source once before activating the scanner:

```sh
bn register-source --name bitcoin --normalized \
    --description "ECDSA + Schnorr on secp256k1"
```

(See [`bn register-source`](../reference/cli.md).)

## Correctness notes

Behaviours that keep the orphan set to genuine intrinsic / out-of-scope
cases rather than scanner bugs:

- **DER pre-filter is lax.** `looks_like_der_sig` is a coarse bounds
  check (`len in 9..=80`); `from_der_lax` makes the parse decision, so
  pre-BIP66 non-canonical DER is not dropped before attribution.
- **RPC `id` is validated.** Canonical-hash ordering depends on the
  JSON-RPC `id`; a missing or non-numeric `id` fails loud, not silent.
- **Submit-then-orphan ordering.** Per block the scanner hands the block
  to the submit sink first and writes orphans second. Through the submit
  pool that hand-off is an enqueue, so a server rejection surfaces at a
  later enqueue or at the checkpoint drain, possibly after that block's
  orphans are already in the JSONL; the drain still halts the run before
  the checkpoint, so the cost is at most repeated orphan lines on the
  re-walk. `last_completed_height` is absent from the
  on-disk progress format, making a post-crash `missing_prevout` skew
  structurally impossible.
- **Per-call submit timeout.** `tokio::time::timeout(deadline, …)` is
  plumbed through `SubmitSink`, so a stuck stream can't hang `submit_block`.
- **BIP341 annex.** `SighashSpec::TaprootKey { annex }` /
  `TaprootScript { annex }` capture the witness annex (the final witness
  element leading with `0x50` when ≥ 2 elements); `attribute.rs` threads
  it into `taproot_signature_hash`. Annex test coverage is the single-sig
  leaf without `OP_CODESEPARATOR`; multi-sig-with-annex, codesep + annex
  interaction, and the bare `0x50` (length-1) annex shape share the same
  plumbing but are not regression-pinned.
- **`SIGHASH_FORKID` chains.** A hand-rolled FORKID digest
  ([`forkid.rs`](../../extractors/bitcoin/src/forkid.rs), pinned against
  rust-bitcoin BIP143) keyed by a closed `--source` fork table
  ([`chain.rs`](../../extractors/bitcoin/src/chain.rs)) handles BCH / BSV
  / BTG; a zero-verified tripwire
  ([`tripwire.rs`](../../extractors/bitcoin/src/tripwire.rs)) aborts a
  wrong-chain run loud. `--source` is a required, validated enum with no
  default.

## Chain scope (which "Bitcoin chains" this covers)

The scanner is **chain-agnostic by construction** — it hardcodes no network
magic, no address version bytes, no chain detection. It works entirely from
`scriptPubKey` + consensus serialisation, and it **verifies every signature
against the sighash it computed before recording it** ([`attribute.rs`](../../extractors/bitcoin/src/attribute.rs)
`verify_ecdsa` / `verify_schnorr`). That verify-before-record gate is what
makes the answer below crisp: a chain whose sighash we *don't* implement
never produces a wrong `(r, s, h)` triple — it produces an `OrphanRecord`
with `reason = "no_candidate_verified"` instead.

The chain is **not** auto-detected — `--source` is a required, validated enum
over the table below; an unknown value is a loud startup error (no
`default_value`). The fork id and fork height of a `FORKID` chain are
intrinsic to the chain, not operator inputs: the extractor holds a closed
table keyed by `--source` ([`chain.rs`](../../extractors/bitcoin/src/chain.rs)). So "will it work for all Bitcoin chains?" splits cleanly:

| `--source` | Curve | Sighash vs. Bitcoin Core | Covered today? |
|---|---|---|---|
| `bitcoin` (mainnet / testnet / signet / regtest) | secp256k1 | identical | ✅ yes — point `--rpc-url` at any `bitcoind`-compatible node |
| `litecoin` | secp256k1 | identical (legacy + BIP143 SegWit) | ✅ yes, except MWEB extension-block kernels |
| `dogecoin` | secp256k1 | identical legacy (no SegWit) | ✅ yes |
| `bitcoin-cash` (BCH) | secp256k1 | **`SIGHASH_FORKID` (0x40)** — BIP143-style digest for *all* inputs, 24-bit fork id (0) folded into the sighash type, active at/above the BCH UAHF (height 478559) | ✅ yes — hand-rolled FORKID digest ([`forkid.rs`](../../extractors/bitcoin/src/forkid.rs)) |
| `bitcoin-sv` (BSV) | secp256k1 | same `FORKID` scheme as BCH (shares fork id 0; inherits the BCH UAHF switch height) | ✅ yes |
| `bitcoin-gold` (BTG) | secp256k1 | `FORKID` with fork id **79**, active at/above height 491407 | ✅ yes |
| Zcash | secp256k1 (transparent) | own transparent sighash; shielded spends aren't ECDSA | ❌ no |

The `FORKID` digest is BIP143 with the chain's 24-bit fork id folded into the
high bits of `nHashType`
([Bitcoin Cash replay-protected-sighash spec](https://github.com/bitcoincashorg/bitcoincash.org/blob/master/spec/replay-protected-sighash.md)).
The **fork height** in the table is the Core→FORKID switch: a fork chain
carries pre-split (Bitcoin Core-digest) history below it, so a full-history
scan uses the Core digest below the fork height and the FORKID digest at/above
it — no operator start-height constraint. Verify-before-record still gates
every sig, so a wrong digest never produces a wrong `(r, s, h)` — it orphans.

A `FORKID` chain scanned with the wrong digest would **fail quiet**
(100 % orphans, indistinguishable from "no biased nonces"). The
**zero-verified tripwire** guards against this: the run aborts fatally at
the first checkpoint that processed a signed input but verified nothing
([`tripwire.rs`](../../extractors/bitcoin/src/tripwire.rs)), naming
`SIGHASH_FORKID` as a likely cause. The tripwire is degenerate, not a
tunable rate (no `--max-orphan-rate`): a correctly-configured supported
chain always verifies something within a checkpoint window.

## Out of scope here

Tracked separately:

- Dependency upgrades (`bitcoin 0.32 → 0.33`, `secp256k1 0.29 → 0.30`,
  `bincode 1 → 2`).
- A live-tonic-server integration test that exercises the real
  `GrpcSink` timeout / submit path end-to-end. Current tests drive the
  trait seam via `RecordingSink` / `SlowSubmitSink`.

## Per-sig schema notes

- **Per-sig metadata.** Every Bundle signature's `metadata` map carries
  `{txid, blk, sp, ht}`. `t` (the block header timestamp) is omitted at sig
  granularity — query by height and join a block-time table downstream.
- **Orphan retention policy.** The local JSONL is append-only and can
  grow large on a full-chain run. Rotate / archive externally is the
  current expectation; no in-process rotation today.
