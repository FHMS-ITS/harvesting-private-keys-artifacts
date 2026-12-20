# Ethereum extractor

> Streaming-only Rust extractor for tier-(iii) EVM L1 chains —
> Ethereum mainnet, Gnosis, Polygon PoS, BSC. Signatures flow
> `block → process_block → SubmitStream`; no msgpack staging.
> One process per chain.

Extracts one ECDSA signature per transaction from an archive node,
recovering the signer pubkey from `(v, r, s)` + the type-specific
transaction hash, plus one signature per EIP-7702 inner authorisation
on type-4 txs. ECDSA on secp256k1 only. The recovered Q is compressed
to SEC1 (33 B) before submit, satisfying the producer-normalises rule
shared by every extractor ([overview](overview.md)). The Rust extractor is
authoritative for the tx-type RLP arms.

## How the bytes flow

| | |
|---|---|
| Source code | [`extractors/ethereum/`](../../extractors/ethereum/) — Rust crate `ethereum-extractor` (`src/` modules `classify`, `recover`, `verify`, `auth7702`, `bundle`, `rpc`, `sink`, `submit_pool`, `progress`, `config`, `metrics`, `main`; the reorg ring is the shared `extractor_common::reorg`) |
| Input | Archive node JSON-RPC (`eth_getBlockByNumber` full-tx, `eth_getCode` for type-4 auth verification) — Erigon / Nethermind / Bor / bsc-geth depending on chain |
| Algo / curve | ECDSA on secp256k1 |
| Output | every attributed signature (outer tx + EIP-7702 inner auth) streamed to `bn api` via gRPC `SubmitStream`, one stream call per block — pipelined across a `--submit-concurrency` pool so acks overlap extraction |

Per-block flow (one process per chain):

1. Detect canonical tip via `eth_blockNumber`; reconcile against the
   ring buffer ([§ Reorg model](#reorg-model)).
2. `eth_getBlockByNumber(h, true)` for each block in
   `last_extracted_height + 1 → tip`, with internal RPC concurrency
   capped by `--rpc-concurrency`.
3. For each tx in the block, **recovered across cores** (rayon inside a
   `spawn_blocking`, so the CPU-bound recovery neither runs single-lane
   nor blocks the async runtime that drives the submit pool):
   - If `r == 0 && s == 0`: skip ([§ Skipped txs](#skipped-txs)).
   - Otherwise classify by `type`, compute the typed `msg_hash`,
     ECDSA-recover Q, and **verify** against `tx.from`
     ([§ Verification](#verification)).
   - If `type == 4`: iterate the `authorizationList`, computing the 7702
     auth digest and recovering Q' for each (the `eth_getCode` verify is
     batched per block, off this path — [§ Verification](#verification)).
   The pure per-tx results come back in tx order, so the sequential
   metric/emit pass and bundle assembly stay deterministic.
4. Bundle assembly within the block: group signatures by `(pubkey,
   curve, algo, source)` — one `Bundle` per distinct EOA per block.
   Outer-tx sigs and 7702 inner-auth sigs for the same EOA share a
   bundle; the metadata `a` key discriminates kind.
5. **Enqueue the block's Bundles onto the concurrent submit pool** —
   one `SubmitStream` call per block, up to `--submit-concurrency` in
   flight. Enqueue returns immediately, so this block's ack RTT overlaps
   the next blocks' fetch + recover instead of gating them. The pool
   bumps `bundles_submitted_total` on each block's ack, off the driver's
   critical path.
6. Advance the in-memory `last_extracted_height` + push the ring-buffer
   entry for this height **optimistically, on enqueue**. Every
   `--checkpoint-every` blocks (and at cycle end / SIGINT): **flush the
   pool** — block until every enqueued Bundle is durably acked, surfacing
   any submit error loud — *then* atomically rewrite `progress.json`
   with `last_extracted_height` + the serialised ring buffer. This
   flush-before-checkpoint barrier keeps the persisted cursor behind the
   durable-ack frontier: a saved height `H` proves every block `≤ H` is
   acked. A crash between checkpoints resumes at the last saved height +
   1 and re-extracts the unacked tail; the `(key_id, r, msg_hash)` PK
   dedups the re-emission ([overview](overview.md)).

## Classification & sighash

Classification dispatches through `alloy-consensus` `TxEnvelope` and
calls each type's `signature_hash()`, so RLP/keccak coverage tracks the
alloy stack. The `msg_hash` constructions:

- **Type 0 (legacy).** Pre-EIP-155:
  `keccak256(rlp([nonce, gasPrice, gas, to, value, data]))` —
  `v ∈ {27, 28}`, `recovery_v = v − 27`. EIP-155:
  `keccak256(rlp([…, chain_id, 0, 0]))` —
  `chain_id = (v − 35) / 2`, `recovery_v = v − (chain_id · 2 + 35)`.
  alloy's `TxLegacy` decoder folds `v → y_parity ∈ {0, 1}` regardless
  of input shape.
- **Type 1 (EIP-2930).** `keccak256(0x01 ‖ rlp([chain_id, nonce,
  gasPrice, gas, to, value, data, access_list]))`. `recovery_v = v`.
- **Type 2 (EIP-1559).** `keccak256(0x02 ‖ rlp([chain_id, nonce,
  maxPriorityFeePerGas, maxFeePerGas, gas, to, value, data,
  access_list]))`. `recovery_v = v`.
- **Type 3 (EIP-4844).** `keccak256(0x03 ‖ rlp([…, maxFeePerBlobGas,
  blob_versioned_hashes]))`. `recovery_v = v`.
- **Type 4 (EIP-7702).** Outer:
  `keccak256(0x04 ‖ rlp([chain_id, nonce, maxPriorityFeePerGas,
  maxFeePerGas, gas, to, value, data, access_list, authorization_list]))`.
  `recovery_v = v`. Inner: see next section.

An envelope variant the extractor has no arm for (a future EIP tx type)
halts the block with a descriptive error — never a silent passthrough,
since mis-attribution would corrupt the pubkey ↔ source mapping.

## EIP-7702 inner authorisations

Type-4 txs carry `authorizationList: [(chain_id, address, nonce,
y_parity, r, s), …]`. Each entry is an ECDSA signature by an EOA over
the **authorisation digest**:

```
auth_digest = keccak256(0x05 ‖ rlp([chain_id, address, nonce]))
```

Per-entry handling: recover Q' from `(y_parity, r, s, auth_digest)`,
verify via `eth_getCode` at the recovered authority address
([§ Verification](#verification)), then emit the auth signature with
metadata `a = <auth_index>` and `c = <auth_chain_id>` — **regardless**
of whether the chain accepted the auth (a rejected auth is still real
biased-nonce material). A successful auth writes the delegation marker
`0xef0100 ‖ delegated_target` (23 B) to the authority's code slot.

Two wire-quirks are handled so genuine auths are captured, not dropped.
The canonical auth parity is `0/1`, but a wallet may encode it
with the legacy `v = 27 + recid` offset (`27/28`); we normalise `27 → 0`,
`28 → 1` (an EIP-155 `v ≥ 35` is **not** interpreted — the tuple carries its
own `chain_id`, so that would be a guess) and skip any other byte as
`auth_bad_parity`. And an auth need not be low-`s` (only *applied* auths must
be); recovery normalises `s → low-s` internally to recover the key while the
emitted `(r, s)` is left byte-exact — renormalising the emitted `s` would flip
the nonce `k → −k`.

**`chain_id == 0` is replayable across chains.** The `source` is the
*observing* chain — whichever chain's block the tx was found in; the
logical binding lives in metadata `c`.

## Verification

A self-verify against the recovered Q is useless: `ECDSA-recover` and
`ECDSA-verify` are mathematical inverses on secp256k1, so it passes
trivially even on a wrong `msg_hash`. Catching an RLP/sighash arm bug
needs an independent oracle — the address the node already attributes.

**Outer tx:** derive the Ethereum address
(`keccak256(uncompressed_Q[1:])[-20:]`) from Q and compare to `tx.from`
(carried in the `eth_getBlockByNumber(_, true)` response). A mismatch
halts the block (structured log + `outer_tx` mismatch counter).

**EIP-7702 inner auth:** `eth_getCode` at the recovered authority
address, classified —

| Outcome | Meaning | Action |
|---|---|---|
| `Match` | code is `0xef0100 ‖ auth.address` | chain accepted the auth as extracted; emit, `auth7702_verified` counter |
| `NotApplied` | code empty or non-7702 | chain rejected the auth (replay-protected / nonce mismatch); emit anyway, `auth7702_not_applied` counter |
| `OtherDelegation` | 7702 marker to a *different* target | a later valid auth for the same authority (this or another type-4 tx in the block) won — EIP-7702 is last-valid-wins, so `get_code` at block-end routinely credits a different target; emit anyway, `auth7702_other_delegation` counter |
| `Unavailable` | the batched `get_code` failed for this authority | the signature is already emitted; label only, `auth7702_verify_unavailable` counter |

The `get_code` lookups are **batched to one JSON-RPC round-trip per block**
over the block's distinct authorities — the verify only labels
a metric, so it stays off the per-auth critical path.

**Every** outcome emits — the auth-tuple ECDSA signature is correct
biased-nonce material regardless of whether, or to which target, the
chain applied the delegation. `get_code` is a *soft* oracle that does
**not** gate emission (halting on `OtherDelegation` is a false positive
that would stall the extractor). But it is not
decorative: the auth path has **no ground-truth `from`**, and
`recover_signer`'s self-verify is circular, so `Match` is the *only*
external confirmation that the `auth.address` RLP parse (and thus the auth
digest) is correct. Auth-digest correctness therefore rests on
**monitoring** — a systematic auth-digest bug surfaces as
`auth7702_verified` stuck at 0 while auths are still emitted, or as a
sustained `auth_unrecoverable` skip rate (both alerted).

## Skipped txs

Signatures with `r == 0 && s == 0` are skipped — chiefly **Polygon
state-sync transactions**, system-injected txs signalling Heimdall
bridge state into Bor (`from == 0x000…0`, `r == s == v == 0`; normal
block content, not error data), plus any other consensus-inserted tx
following the same "no signature" convention.

Each skip increments `ethereum_extractor_skipped_total{chain, reason}`.
Outer-tx skips also emit a structured WARN log (`{chain, block, txid, reason}`);
`auth_bad_parity` and `auth_unrecoverable` log `{block, txid, auth_index}` plus
the raw parity byte or the recovery error; `auth_no_signature` is counted only.
The `reason` values:

| `reason` | What it skips |
|---|---|
| `no_signature` | outer tx with `r == 0 && s == 0` (Polygon state-sync / system txs — no signature exists) |
| `auth_no_signature` | an EIP-7702 auth tuple with `r == 0 && s == 0` — no signature exists |
| `auth_bad_parity` | an EIP-7702 auth whose parity byte is neither `0/1` nor legacy `27/28` (genuinely malformed; the log records the raw parity byte) |
| `auth_unrecoverable` | an EIP-7702 auth whose signature does not recover (junk the protocol itself skips) |
| `unsupported_envelope` | a tx of a **future** envelope type we have no sighash arm for |

The skips are **fail-soft on tolerated wild data, never a halt**:
EIP-7702 itself skips a malformed auth while the enclosing type-4 tx stays
mined, and an undecodable future tx type must not zero out capture of every
*other* tx in the stream. We never mis-attribute — nothing is emitted for a
skipped item. An `unsupported_envelope` is alerted so we add the arm.

The **outer-tx** path stays strict by contrast: a `from`-mismatch or a mined
tx that will not recover is an *unexplained* correctness alarm (ground-truth
`tx.from` exists), and still **halts** the block loud — silently skipping it
could drop a whole tx-class while the extractor looks healthy.

## Reorg model

Extracts at the canonical tip with **no finality lag**: reorged-out
signatures are still real signatures over real messages by real EOAs,
and the pipeline wants every observable bit of biased-nonce material.

- Each process keeps a per-chain **ring buffer** of the last K
  `(height, block_hash)` entries.
- Each polling cycle reads the tip first, then re-verifies the buffer.
  Common case is **O(1)**: because block hashes chain, one
  `eth_getBlockByNumber(h, false)` at the highest buffered height
  settles the whole buffer — if that hash still matches and the chain is
  at least that long, nothing below can have diverged. Only when that
  single check fails does a **bounded** `eth_getBlockByNumber(_, false)`
  sweep run, over buffered heights `≤ tip` (never above the current
  head). A buffered height the node returns `null` for (momentarily above
  a lagging head) is **skipped, not treated as a reorg** — treating it as
  one is what previously busy-spun the reorg path. The O(1) check is sound
  because the buffer is kept a valid hash chain: extraction only appends a
  block whose `parent_hash` links to the previous entry, so a reorg that lands
  **mid-cycle** (the concurrent `start..=tip` fetch mixing pre- and post-reorg
  blocks) breaks that link and ends the cycle early, leaving the buffer
  consistent for the next poll's check to rewind from.
- If a buffered hash diverges from the current canonical hash at height
  H, re-extract from H to tip and rewrite the buffer from H onward.
  Differing reorg variants land as distinct `bn.signatures` rows
  (different RLP ⇒ different `msg_hash`). Identical variants (rare —
  same RLP across forks) collapse via the `(key_id, r, msg_hash)`
  `UNIQUE` PK ([overview](overview.md)). No special handling.
- The idle pause (`--poll-interval-secs`) applies after **every** cycle,
  including one that handled a reorg, so a repeatedly-firing near-tip
  reorg cannot busy-spin the node. A catch-up/backfill drains its whole
  range in a single cycle, so the pause never costs catch-up throughput.

Per-chain K (max re-extracted depth):

| Chain | K |
|---|---|
| `ethereum` | 128 |
| `gnosis` | 128 |
| `bsc` | 64 |
| `polygon` | 512 |

Polygon's larger K reflects its historical reorg-depth bound. K is
operator-configurable (`--reorg-window`), but only when `progress.json` is
created: a resumed buffer keeps the capacity it was persisted with. The
serialised buffer in `progress.json` is bounded at K entries (≈ 17 KB of
pretty-printed JSON at K = 128).

## Mapping to the new pipeline

Per-signature mapping to the `Bundle` proto
([schemas reference](../reference/schemas.md)):

| Bundle field | Source |
|---|---|
| `pubkey` | recovered Q compressed to 33 B SEC1 |
| `curve` | `CURVE_SECP256K1` |
| `algo` | `ALGO_ECDSA` |
| `source` | observing chain — `eth-mainnet`, `eth-gnosis`, `eth-polygon`, or `eth-bsc` |
| `pubkey_metadata` | empty — all provenance lives at signature granularity |
| `signatures[].msg_hash` | typed sighash (32 B big-endian; `bits2int` is identity for 32-B hashes on secp256k1 — see [overview](overview.md) and [math](../math.md)) |
| `signatures[].r/s` | `r` / `s` from the tx (32 B big-endian) |
| `signatures[].metadata` | grammar below |

Per-signature metadata grammar. The `id`/`blk` base keys deliberately match
the legacy msgpack backfill grammar already in `bn.signatures` for eth-mainnet
(the only path that has populated it so far), so live extraction and the
historical corpus stay **one** grammar and never split (see
[database.md](../reference/database.md)). `a`/`c` are additive EIP-7702 keys
the corpus never carried.

| Key | Value | Present when | Purpose |
|---|---|---|---|
| `id` | tx hash, lowercase hex | always | source-tx traceability |
| `blk` | block number, decimal | always | temporal ordering |
| `a` | auth-list index, decimal | **only** EIP-7702 inner auth | kind discriminator + position in auth list |
| `c` | auth's own `chain_id`, decimal | **only** EIP-7702 inner auth | chain-bound (`'1'`, `'100'`, …) vs replayable (`'0'`) |

`chain_id`, `tx_type`, `kind`, `from` are deliberately omitted: chain
is in `source`; tx_type is recoverable via an `id` lookup; kind is the
presence of `a`; outer-tx `from` is derivable from Q. `id` is
hex-encoded because `Bundle.signature.metadata` is `map<string,
string>` (UTF-8); `bn api` persists it **verbatim** (lowercase hex, no
`0x`) into the Postgres JSONB row — byte-for-byte the backfill's `id`
form, which is what keeps live and backfilled eth-mainnet one grammar.
One busy mainnet block emits tens to hundreds of `Bundle`s in a single
`SubmitStream` call.

## Resume contract

Per-chain `progress.json` holds:

```json
{
  "version": 1,
  "last_extracted_height": <u64>,
  "reorg_buffer": {
    "capacity": <K>,
    "entries": [{ "height": <u64>, "hash": "0x<hash_hex>" }, …]
  }
}
```

Resume always starts at `last_extracted_height + 1`. Blocks submitted
between the last checkpoint and a crash get re-submitted; the
`(key_id, r, msg_hash)` PK collapses the duplicates
([overview](overview.md)). The ring buffer is repopulated
from disk so the first post-resume polling cycle runs the same reorg
check it would have before the crash.

`--resume` modes: `auto` (default — load `progress.json` and continue),
`none` (refuse to start if one exists), `rebuild` (delete it and start
fresh). Semantics identical to the [Bitcoin extractor](bitcoin.md)'s
`--resume`.

## Prerequisites

Register all four tier-(iii) sources (`eth-mainnet`, `eth-gnosis`,
`eth-polygon`, `eth-bsc`) once before activating any extractor process.
These are the `Chain::source_name()` values — note they differ from the
`BN_EXTRACTOR_CHAIN` arg (chain `ethereum` → source `eth-mainnet`). EIP-2
mandates low-S, so each is `--normalized`:

```sh
bn register-source --name eth-mainnet --normalized \
    --description "Ethereum mainnet"
# …repeat for eth-gnosis / eth-polygon / eth-bsc
```

(See [`bn register-source`](../reference/cli.md).) The `@`-prefix is
reserved for system sentinels and a `bn.sources`
CHECK constraint forbids it from user-registered names; extractors
never emit `@`-prefix sources.

## Per-process operation

One `ethereum-extractor` process per chain — each with its own
`progress.json` (per-chain subdir under `--state-dir`), ring buffer,
RPC pool, and `SubmitStream` connection to `bn api`. Config (flags or
env; `--help` for the full set):

| Flag | Purpose |
|---|---|
| `--chain {ethereum,gnosis,polygon,bsc}` | source name + protocol arms to enable |
| `--rpc-url` | archive-node JSON-RPC endpoint |
| `--bn-api-url` | `bn api` gRPC endpoint |
| `--rpc-concurrency N` | block-fetch concurrency cap (default 4) |
| `--submit-concurrency N` (`BN_EXTRACTOR_SUBMIT_CONCURRENCY`) | concurrent in-flight `SubmitStream` calls (default 16, ≥1). The poll loop enqueues each block onto the pool and keeps fetching + recovering, so submit ack RTTs overlap extraction instead of serialising behind each per-block ack — the backfill throughput fix. One in flight suffices at live tip; the default suits a deep backfill. Backpressure bounds in-flight submits to this many (bound-to-avoid-unbounded-growth, **not** a throttle — size it to overlap, never below the ingest drain). |
| `--reorg-window K` | override per-chain default ring-buffer depth |
| `--checkpoint-every N` | blocks between `progress.json` flushes (default 16) |
| `--start-block N` / `--end-block N` | optional explicit range — backfill mode. `--start-block` at or below the persisted reorg-buffer tip is rejected at startup (clear the state dir to re-seed there). |
| `--resume {auto,none,rebuild}` | resume policy |
| `--state-dir` | progress.json location (per-chain subdir) |
| `--submit-timeout-secs` / `--poll-interval-secs` | per-block SubmitStream timeout / idle poll pause |
| `--max-bundles-per-sec R` (`BN_EXTRACTOR_MAX_BUNDLES_PER_SEC`) | optional, default-off flood governor: caps Bundles/sec submitted to `bn api` — one token per per-key `Bundle` (= one `sig.ingest` publish) — so a bulk backfill can't outrun the ingest worker's drain rate. Omit for uncapped; must be >0. **Size it only per the shared doctrine** (cap just the one backfilling producer, size above the ingest drain rate, scale ingest rather than lowering the cap): see [Sizing the bundle flood governor](solana.md#sizing-the-bundle-flood-governor) |
| `BN_EXTRACTOR_SHARED_POT_URL` (env only) | optional **aggregate** flood governor across *all* extractors: a shared Redis token bucket (`redis://shared-pot:6379`) caps the *combined* Bundle rate, not just this process's. Off unless set; the rate is seeded in the pot, not here. Fail mode via `BN_EXTRACTOR_SHARED_POT_FAIL_MODE` (default `closed` = pause on a Redis outage, never re-flood; `open` = keep going uncapped). Join per `deploy/extractors/`; see [Sizing the shared pot](solana.md#sizing-the-shared-pot). Applies to gnosis too (same binary) |
| `--metrics-addr` (`BN_METRICS_ADDR`) | `host:port` to serve Prometheus `/metrics`; empty/unset = no listener. See [Metrics and observability](#metrics-and-observability) |

Backfill and live-tip share this binary; the only difference is whether
the polling loop has work or has reached tip. Sharding across RPC
endpoints is a config layer-on (several processes per chain, each with
a `--start-block`/`--end-block` slice, a distinct `--rpc-url`, and a
distinct `--state-dir`, since the `progress.json` path is derived from
`--state-dir` and `--chain` only), not a separate code path.

## Metrics and observability

With `--metrics-addr host:port` (env `BN_METRICS_ADDR`, empty/unset = off) the
extractor serves a Prometheus `/metrics` endpoint — the same env var and `:9100`
container port the `bn-*` services (and the [cardano extractor](cardano.md#metrics-and-observability))
use. The bind is **fail-loud at startup** (a bad address or a taken port exits
immediately, rather than silently leaving Grafana without the extractor's series);
the accept loop then runs detached and never halts extraction. Every counter carries
a const `chain` label so a multi-chain deploy scraped through one target stays
separable (`ethereum_extractor_*`):

| metric | meaning | derived panel |
|---|---|---|
| `bundles_submitted_total{chain}` | per-pubkey `Bundle`s submitted to `bn api` (one pubkey each), on ack | `rate(...)` = **keys/s** |
| `extracted_total{chain,kind}` | signatures extracted + submitted, by kind (`outer_tx`, `auth7702_verified`, `auth7702_not_applied`, `auth7702_other_delegation`, `auth7702_verify_unavailable`) | `sum(rate(...[5m]))` = **sigs/s** |
| `skipped_total{chain,reason}` | txs skipped at extraction (e.g. `r==s==0` system txs) | operator WARN complement |
| `mismatch_total{chain,kind}` | address-derivation verify failures | expected 0; non-zero halts the block |
| `reorg_events_total{chain,depth_bucket}` | ring-buffer divergence events | reorg rate by depth |

`bundles_submitted_total` is a submitted-count throughput proxy: it counts a key
once per block it appears in (and once per reorg re-extraction), so it is O(1)
memory, not a distinct-key gauge. The **Extractors** Grafana dashboard
(`deploy/grafana/dashboards/extractors.json`) graphs keys/s, sigs/s, verify
mismatches, throughput by chain, and sigs/s split by `kind`.

### Running it as a compose service

The extractor runs from the committed `deploy/extractors/ethereum/` project (gnosis
has its own `deploy/extractors/gnosis/`), which builds `Dockerfile.ethereum-extractor`
and runs it in follow mode with `/metrics` on `:9100` (scraped in-network by the
controller Prometheus, `deploy/prometheus/controller.yml`). It is its own compose
project, decoupled from the controller — copy `.env.sample` → `.env` first (see
[deploy/extractors/README.md](../../deploy/extractors/README.md)):

```
cd deploy/extractors/ethereum
cp .env.sample .env          # set ETHEREUM_STATE_DIR, ETHEREUM_RPC_URL, CONTROLLER_NETWORK, …
docker compose -p ethereum-extractor up -d
```

One process drives one chain (`BN_EXTRACTOR_CHAIN`, which the compose file sets to
`ethereum`; the binary has no default). It reaches
both under the names the config already expects — the archive node at
`${ETHEREUM_RPC_URL}` (erigon's container IP on its external network) and bn-api on
`bn-api:50051` (joining the controller's docker network, `${CONTROLLER_NETWORK}`) —
see [Connectivity](#connectivity) below.
`progress.json` lives on the `${ETHEREUM_STATE_DIR}` bind
(`/srv/biased-nonces/data/ethereum`), so a restart resumes.

## Connectivity

The extractor, erigon, and the controller stack are **co-located on one box** (the
controller host). The compose project attaches to two external docker networks so every
name the config expects resolves in-network — no tunnels, no `socat` proxies:

- **Node.** The extractor joins erigon's compose network (external
  `${ETHEREUM_NODE_NETWORK}`, default `erigon_default`) and points `BN_EXTRACTOR_RPC_URL`
  (`${ETHEREUM_RPC_URL}`) at erigon. Mainnet erigon rejects a DNS-name Host header
  unless it runs `--http.vhosts=*`, so the URL is erigon's **container IP**
  (host-specific, in `.env`); gnosis-erigon runs `--http.vhosts=*` and is dialled by
  DNS name. The RPC — many `eth_getBlockByNumber`/`eth_getCode` round trips per cycle —
  stays local.
- **Submit.** The extractor joins the controller's docker network (external
  `${CONTROLLER_NETWORK}`) and its `BN_API_URL=http://bn-api:50051` resolves to the
  local bn-api. It stays its **own** compose project so `bn-api` never resolves to a
  throwaway test stack.
- **Metrics.** On that same controller network the extractor's service name
  `ethereum-extractor` resolves, so the committed scrape target `ethereum-extractor:9100`
  (`deploy/prometheus/controller.yml`) reaches its `:9100` with no edit.

Host-specific values (`${ETHEREUM_STATE_DIR}`, `${ETHEREUM_RPC_URL}`,
`${CONTROLLER_NETWORK}`, …) live in the gitignored `.env`; the committed
`deploy/extractors/ethereum/docker-compose.yml` carries only the repo-relative build
and `${VAR}` placeholders.

## Out of scope

- **Mempool extraction.** Needs different RPC plumbing
  (`txpool_content` on geth-likes, not uniformly available or retained).
- **L2 rollups.** Optimism, Arbitrum, Base etc. carry non-standard tx
  types (OP-stack deposit `0x7E` with no signature, Arbitrum internal
  tx types) and L1-derived finality that would expand the tx-type
  whitelist + reorg model.
- **Testnets.** Sepolia / Holesky / Gnosis Chiado / Polygon Mumbai /
  BSC testnet — same code path as their mainnets, not yet activated.
- **BLS / consensus-layer signatures.** Beacon-chain attestations,
  sync-committee sigs, deposit sigs are BLS12-381, not ECDSA.
- **EIP-712 typed-data signatures.** Off-chain login / permit / meta-tx
  signatures are not observable from an archive node.
