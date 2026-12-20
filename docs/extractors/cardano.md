# Cardano extractor

A streaming Rust producer (`extractors/cardano/`) that reads blocks straight
from a Cardano node over the **node-to-node (n2n)** mini-protocols via
[`pallas`](https://github.com/txpipe/pallas), extracts every attributable
Ed25519 signature in each block, verifies each against its exact signed message,
and submits them to `bn api` via gRPC `SubmitStream`. Like Solana it is an
EdDSA/Ed25519 source, and it reuses the solana
extractor's concurrent-submit + contiguous-prefix-watermark design almost
verbatim — read [solana.md](solana.md) first; this doc covers only what is
Cardano-specific.

`curve = EDWARDS25519 (8)`, `algo = EDDSA (3)`, `source = "cardano"`.

## Data source: a Cardano node over n2n

The block source is a synced `cardano-node`'s node-to-node mini-protocols (TCP,
conventionally `:3001`), driven through `pallas::network::facades::PeerClient`:

- **ChainSync** is used *only to anchor* the stream: `find_intersect` validates
  the resume `Point` is on the node's chain and returns the node's tip, whose
  block number sets the immutable frontier. (For a fresh origin start it also
  walks minimally to the first block's `Point`, since BlockFetch needs a concrete
  start.)
- **BlockFetch** does the bulk work: a single `request_range([resume, tip])`
  streams every block *body* in chain order via `recv_while_streaming`, and the
  extractor derives each block's `(slot, hash, number)` straight from its body.
  It never walks ChainSync header-by-header — that is one request/response round
  trip *per header* (only a few per second), whereas BlockFetch streams bodies
  back-to-back, the way a node bulk-syncs a peer (recovery is ~hundreds of times
  faster). One body is pulled per step, so memory stays bounded to a single block
  no matter how far behind the resume anchor starts.

### No finality lag — we take every block (`--immutable-lag 0`)

By default the extractor streams **all the way to the node's tip**
(`--immutable-lag 0`) — every block, including the volatile head Cardano may still
reorg. This is deliberate and matches the ethereum/bitcoin extractors: a block
that later rolls back was still *signed* by real keys with real nonces, so its
signatures are valid attack data we want, orphaned or not. `--immutable-lag k`
(the old `k = 2160`) instead stops `k` blocks short of the tip, skipping the head.

**Within a pass** there is no reorg action: if a processed block reorgs, its
signatures simply stay in the corpus and the new canonical block's are added
next pass — ingest dedups on `UNIQUE (key_id, r, msg_hash)`, so the overlap is
free. BlockFetch streams in chain order, so the slot-ordered watermark stays
valid within a pass.

**Across a restart**, though, `--immutable-lag 0` means the newest checkpointed
anchor can itself be a volatile-tip block that later loses a reorg — and
`--checkpoint-every` is a save *frequency* (in slots), **not** a depth behind the
tip, so it does not make the anchor immutable. A resume against that single
orphaned `(slot, hash)` would `find_intersect`-fail and crash-loop. So, like the
ethereum/bitcoin extractors, the
extractor keeps a small **rollback ladder** — the last `LADDER_CAP` (64)
checkpoint anchors in `progress.json` (`resume_ladder`), newest-first. On resume
it hands the primary anchor **plus** the ladder to `find_intersect`, and the node
re-anchors on the highest candidate still on its chain; the pass then re-fetches
forward from there (overlap dedup'd). Only a reorg deeper than the whole ladder
fails loud rather than silently restarting from genesis.

(A chain with fewer than `k` blocks would have `tip_height − k` saturate to `0`
and stop almost immediately. Mainnet has ≫ `k` blocks, so this only affects a
fresh testnet.)

## Signature populations

Seven populations, each verified against its **exact** signed message with a
from-scratch `s·B == R + e·A` (`eddsa.rs`). Epoch-boundary headers carry no
signatures; Byron main blocks carry a producer/delegation header signature (plus
its delegation-certificate signature) and tagged tx witnesses; Shelley-onward
blocks carry opcert + KES header signatures and tx witnesses.

| kind (`k` metadata) | message `M` |
|---|---|
| `tx_vkey` | Shelley+ transaction body hash (`tx.hash()`), signed directly |
| `tx_bootstrap` | Shelley+ tx body hash, signed directly (Byron-style address witness; the `public_key` is the bare 32-byte Ed25519 key — the chain code is a separate witness field) |
| `byron_tx` | Byron *tagged* message (see below) |
| `opcert` | `hot_vkey ‖ seq(8B BE) ‖ kes_period(8B BE)` — the cold (issuer) key's operational-certificate signature (cardano-ledger `OCertSignable`) |
| `kes_leaf` | the raw `header_body` bytes, signed by the leaf Ed25519 key recovered from the block's Sum6Kes signature |
| `byron_block` | Byron main-block producer signature — the **delegate** signs `0x30 0x31 ‖ issuer_xpub ‖ 0x09 ‖ CBOR(magic) ‖ CBOR(ToSign)` under heavyweight delegation (the `0x30 0x31` prefix is ASCII `"01"`, **not** byte `0x01`; cardano-ledger `recoverSignedBytes`) |
| `byron_dlgcert` | the genesis **issuer** signs the delegation certificate: `0x0a ‖ CBOR(magic) ‖ bytes(0x30 0x30 ‖ delegate_xpub ‖ CBOR(epoch))` (`0x30 0x30` = ASCII `"00"`) |

### Byron tagged messages (`byron.rs`)

Byron-era transaction witnesses do **not** sign a bare tx hash; they sign a
tagged message binding the signature to its purpose and network (cardano-ledger
`Cardano.Crypto.Signing`):

```
M = signTag ‖ CBOR(protocolMagic) ‖ CBOR(txHash)
```

`signTag` is `0x01` for an ordinary spending witness (`SignTx`) and `0x02` for an
ICO-redemption witness (`SignRedeemTx`); `protocolMagic` is the network's
`Word32` in canonical CBOR (mainnet `764824073` → `1A 2D96 4A09`); `txHash` is
the 32-byte tx id in canonical CBOR (`5820 ‖ hash`). This is **not**
auto-detected by trying candidate constructions — that would be the kind of
heuristic fallback the correctness policy forbids. The extractor builds exactly
this construction and *verifies* every Byron signature against it.

### KES leaf recovery (`kes.rs`)

A Cardano block header is signed by a **KES** (Key Evolving Signature) key, not a
bare Ed25519 key. Mainnet uses `Sum6Kes`: a depth-6 Merkle *sum composition* over
Ed25519, serialized as `[ leaf ed25519 sig (64) ] ‖ 6 × [vk_lhs(32) ‖ vk_rhs(32)]
= 448` bytes. Walking the sum-tree along the block's **in-tree KES period**
(`slot / 129600 − opcert_start_period`) recovers the *leaf* Ed25519 verification
key and its 64-byte signature — a fully-formed Ed25519 signature over the header
body, screenable for nonce bias/reuse like any transaction witness. The descent
is validated in tests against cardano-base's own generated vectors (`key6Sig`
period 0, `key6Sig5` period 5).

The leaf signs the **raw** `header_body` bytes. `pallas` preserves the raw CBOR
of the *whole* header (`[header_body, body_signature]`, via `KeepRaw`), not of
`header_body` alone, so the extractor slices the first array element out of
`header.cbor()` byte-for-byte with a small offset-tracking CBOR skimmer
(`cbor.rs`) — **not** by re-encoding the decoded struct, which is not guaranteed
byte-identical (indefinite→definite lengths, non-minimal ints) and would break
the signed message.

## Wire fields and byte order

Identical to solana (`eddsa.rs`, verified against the worker's
`decode_field`/`decode_point_bytes`): the challenge `e = SHA512(R_enc ‖ A_enc ‖
M) mod L` and the scalar `s` are big-endian; `R_enc` and the pubkey `A_enc`
travel in native RFC 8032 form; `eddsa_nonce_hash = SHA512(M) mod L` big-endian
is the k=h dropped-prefix nonce candidate. (Cardano keys are BIP32-Ed25519, whose
nonce is derived from an extended key, so `nonce_hash` is not expected to equal
the real nonce — it still screens the same weak-signer hypothesis, exactly as on
solana.)

## Fail loud on a verify mismatch

Every extracted signature is verified, and **a verify failure halts the pass**
(`block.rs` `VerifyMismatch`), exactly as the solana extractor treats an
outer-tx-signer mismatch. The justification: these blocks come from a synced node
that already verified every signature it accepted, so a signature that fails to
verify here can only mean a decode or message-construction bug on our side, never
bad on-chain data. Continuing would silently emit correct-looking-but-wrong
scalars, or silently skip real data — either taints the research corpus. **The
first real-node run is what validates every message construction**; a class that
systematically fails halts at its first block, which is the signal to fix the
construction and resume (cheap — the `checkpoint_every`-bounded re-walk is
absorbed by ingest dedup).

## Resume contract

`progress.json` stores `last_extracted_slot` **and** `last_extracted_hash` — n2n
ChainSync `find_intersect` needs the full `(slot, hash)` `Point`, not just a
slot. The persisted anchor is the contiguous-prefix **watermark** (the highest
fetch-sequence whose entire prefix has been acked by `bn api`), never the fetch
cursor: persisting the cursor could write an anchor covering blocks fetched but
never submitted, and resume would skip them (permanent loss the dedup cannot
recover). The watermark tracker carries each fetched block's hash **per
fetch-sequence** (never keyed by slot — a Byron epoch-boundary block and the
epoch's first regular block share an absolute slot, so a slot-keyed map would
collide and persist the wrong hash), so a checkpoint persists the exact hash of
the watermark block. `--resume {auto,none,rebuild}` as on solana. Alongside the
primary anchor, `progress.json` keeps a bounded **rollback ladder**
(`resume_ladder`, the last 64 checkpoint anchors) so a resume survives a
volatile-tip reorg — see the *No finality lag* section above.

### Skipping an already-ingested prefix (`--start-point`)

`--start-point "<slot>:<hash>"` (env `BN_EXTRACTOR_CARDANO_START_POINT`) sets the
resume anchor **explicitly**, overriding the anchor `--resume` resolved. The anchor
is **exclusive** — the walk resumes at the block *after* it — so it names the last
*already-covered* block, **not** the first block to extract. (This is the
deliberate inverse of the ethereum extractor's target-**inclusive** `--start-block`,
which extracts its argument block; n2n is point-addressed, so the natural unit is
the `(slot, hash)` anchor, not a height.) Because `find_intersect` needs a real
`(slot, hash)` — and reaching a height by walking headers from genesis is a
non-pipelined round-trip per block — the flag takes a **point**, not a height:
derive the `(abs_slot, block_hash)` for a target block height from a Cardano
explorer (e.g. keyless [Koios](https://api.koios.rest) `/blocks`), then pass it.

Two safety properties make this robust:

- **Self-validating.** A point not on the node's real chain fails loud at stream
  start (`SourceError::NoIntersection`) — a wrong/typo'd point can never silently
  restart from genesis or intersect the wrong fork.
- **Gap-safe below, lossy above.** Pick a point **at or below** the last block the
  prior ingestion actually covered: the overlap re-walks a few settled blocks that
  `UNIQUE (key_id, r, msg_hash)` dedups away (free), whereas a point *above* the
  last ingested block leaves the in-between blocks extracted by neither run — a
  permanent gap the dedup cannot recover. When the exact stop is uncertain, seed a
  small margin below.

Malformed input is rejected up front (missing `:`, non-numeric slot, non-hex or
non-32-byte hash, or slot `0` — which is origin, so omit the flag for a
from-genesis run).

## Concurrent submission

Extraction (decode + verify + the per-key cap) is **serial** on the fetch thread;
each block's bundles are handed to a pool of `--submit-concurrency` (default 16)
OS threads over a rendezvous channel, so at most that many `SubmitStream` calls
are in flight and the fetch loop back-pressures when the pool is busy. This is
the solana design unchanged. Serial decode sustains ≈ 11–14k sig/s (the full
~200M-sig historical corpus backfills in ~5–8 h once), which is several times the
10 B/month system target, so it is not a fleet-starving bottleneck; the real
throughput ceiling is the per-block submit round-trip, addressed by the pool.
By default there is **no** producer-side rate throttle (`--max-bundles-per-sec`
and the shared pot are opt-in flood governors) — a slow downstream is fixed by
scaling the downstream, never by capping this producer.

## CLI flags

| flag (env) | default | meaning |
|---|---|---|
| `--node-addr` (`BN_EXTRACTOR_CARDANO_NODE_ADDR`) | — (required) | Cardano node n2n address, e.g. `127.0.0.1:3001` |
| `--bn-api-url` (`BN_API_URL`) | — (required) | `bn api` gRPC endpoint |
| `--state-dir` (`BN_EXTRACTOR_STATE_DIR`) | `./progress` | dir for `cardano/progress.json` |
| `--resume` | `auto` | `auto` \| `none` \| `rebuild` |
| `--start-point` (`BN_EXTRACTOR_CARDANO_START_POINT`) | — | explicit resume anchor `"<slot>:<hash>"`; **overrides resume**. Skip an already-ingested prefix — see [Resume contract](#skipping-an-already-ingested-prefix-start-point) |
| `--network-magic` (`BN_EXTRACTOR_CARDANO_MAGIC`) | `764824073` | Cardano `protocolMagic` (mainnet) |
| `--immutable-lag` (`BN_EXTRACTOR_CARDANO_IMMUTABLE_LAG`) | `0` | blocks to stay behind tip; `0` = extract to the tip (all blocks, incl. volatile) |
| `--checkpoint-every` (`BN_EXTRACTOR_CHECKPOINT_EVERY`) | `100` | slots the acked watermark must advance between `progress.json` flushes (slots, not blocks; ≥ 1) |
| `--submit-concurrency` (`BN_EXTRACTOR_SUBMIT_CONCURRENCY`) | `16` | in-flight `SubmitStream` calls |
| `--submit-timeout-secs` | `30` | per-call gRPC timeout |
| `--poll-interval-secs` | `20` | pause between passes (ignored with `--once`) |
| `--max-sigs-per-key` (`BN_EXTRACTOR_MAX_SIGS_PER_KEY`) | uncapped | per-process per-key emission cap |
| `--max-bundles-per-sec` (`BN_EXTRACTOR_MAX_BUNDLES_PER_SEC`) | uncapped | optional, default-off flood governor: caps Bundles/sec to `bn api` — one token per per-key `Bundle` (= one `sig.ingest` publish) — so a bulk backfill can't outrun the ingest worker's drain rate. Must be >0. **Size it only per the shared doctrine** (cap just the one backfilling producer, size above the ingest drain rate, scale ingest rather than lowering the cap): see [Sizing the bundle flood governor](solana.md#sizing-the-bundle-flood-governor) |
| `BN_EXTRACTOR_SHARED_POT_URL` (env only) | off | optional **aggregate** flood governor across *all* extractors: a shared Redis token bucket (`redis://shared-pot:6379`) caps the *combined* Bundle rate, not just this process's. The rate is seeded in the pot, not here. Fail mode via `BN_EXTRACTOR_SHARED_POT_FAIL_MODE` (default `closed` = pause on a Redis outage, never re-flood; `open` = keep going uncapped). Join per `deploy/extractors/`; see [Sizing the shared pot](solana.md#sizing-the-shared-pot) |
| `--once` | off | one pass to the immutable frontier, then exit |
| `--metrics-addr` (`BN_METRICS_ADDR`) | — (off) | `host:port` to serve Prometheus `/metrics`; empty/unset = no listener. See [Metrics and observability](#metrics-and-observability) |

## Validation strategy

Offline unit tests pin the parts that can be pinned without a node: the KES leaf
descent against real cardano-base vectors, the Byron message byte layout, the
CBOR skimmer's verbatim slicing, and the wire-field byte order. **Full block
extraction is validated at first real run**, three ways:

1. **Crypto self-verification at scale.** Every emitted signature already
   verified (fail-loud otherwise), so a completed pass over real blocks *is* the
   proof that every message construction (Byron tag, opcert layout, KES-leaf
   header-body slice, tx-hash witnesses) is correct — a wrong construction cannot
   produce a passing verify.
2. **db-sync completeness cross-check.** `blake2b224` of the extracted transaction
   vkeys must cover the payment-credential population db-sync recorded for the
   same slot range (no witnesses silently dropped).
3. **Per-kind coverage.** The `cardano_extractor_sigs_extracted_total{kind}`
   metric must show non-zero `byron_tx`, `opcert`, and `kes_leaf` — the
   era-specific populations most likely to silently drop out on a header-shape or
   witness-layout change.

## Metrics and observability

With `--metrics-addr host:port` (env `BN_METRICS_ADDR`, empty/unset = off) the
extractor serves a Prometheus `/metrics` endpoint — the same env var and `:9100`
container port the `bn-*` services use. The bind is **fail-loud at startup** (a bad
address or a taken port exits immediately, rather than silently leaving Grafana
without the extractor's series); the accept loop then runs detached and never halts
extraction, like the [heartbeat](solana.md#progress-reporting). The throughput
counters (`cardano_extractor_*`):

| metric | meaning | derived panel |
|---|---|---|
| `blocks_decoded_total` | blocks decoded + extracted | `rate(...)` = blocks/s |
| `sigs_extracted_total{kind}` | verified sigs extracted (pre per-key cap), by population | `sum(rate(...[5m]))` = **sigs/s** |
| `bundles_submitted_total` | per-pubkey `Bundle`s submitted to `bn api` (one pubkey each), on ack | `rate(...)` = **keys/s** |

`bundles_submitted_total` is a submitted-count throughput proxy: it counts a key
once per block it appears in (and once per crash re-walk), so it is O(1) memory,
not a distinct-key gauge. The **Extractors** Grafana dashboard
(`deploy/grafana/dashboards/extractors.json`) graphs keys/s, sigs/s, blocks/s, and
sigs/s split by `kind`.

### Running it as a compose service

The extractor runs from the committed `deploy/extractors/cardano/` project, which
builds `Dockerfile.cardano-extractor` and runs it in follow mode with `/metrics` on
`:9100` (scraped in-network by the controller Prometheus,
`deploy/prometheus/controller.yml`). It is its own compose project, decoupled from the
controller — copy `.env.sample` → `.env` first (see
[deploy/extractors/README.md](../../deploy/extractors/README.md)):

```
cd deploy/extractors/cardano
cp .env.sample .env          # set CARDANO_STATE_DIR, CONTROLLER_NETWORK, …
docker compose -p cardano-extractor up -d
```

It reaches both under the names the config already expects — the cardano-node on
`cardano-node:3001` (joining the node's external compose network) and bn-api on
`bn-api:50051` (joining the controller's docker network, `${CONTROLLER_NETWORK}`) —
see [Connectivity](#connectivity) below.
`progress.json` lives on the `${CARDANO_STATE_DIR}` bind
(`/srv/biased-nonces/data/cardano-extractor`), so a restart resumes.
`--start-point` is deliberately **not** wired into the service (resume is the
steady-state path); to seed a fresh skip, pre-seed that dir or run the binary
directly (see [Skipping an already-ingested prefix](#skipping-an-already-ingested-prefix-start-point)).

## Connectivity

The extractor, the cardano-node, and the controller stack are **co-located on one
box** (the controller host). The compose project attaches to two external docker
networks so every name the config expects resolves in-network — no tunnels, no
`socat` proxies:

- **Node.** The extractor joins the cardano-node's compose network (external
  `${CARDANO_NODE_NETWORK}`, default `cardano_default`) and reads `cardano-node:3001`
  directly. ChainSync is one round trip per header (*not* pipelined in pallas), so
  keeping it local matters.
- **Submit.** The extractor joins the controller's docker network (external
  `${CONTROLLER_NETWORK}`) and its `BN_API_URL=http://bn-api:50051` resolves to the
  local bn-api. It stays its **own** compose project so `bn-api` never resolves to a
  throwaway test stack.
- **Metrics.** On that same controller network the extractor's service name
  `cardano-extractor` resolves, so the committed scrape target `cardano-extractor:9100`
  (`deploy/prometheus/controller.yml`) reaches its `:9100` with no edit.

Host-specific values (`${CARDANO_STATE_DIR}`, `${CONTROLLER_NETWORK}`, …) live in the
gitignored `.env`; the committed `deploy/extractors/cardano/docker-compose.yml` carries
only the repo-relative build and `${VAR}` placeholders.

Register the source before enabling any attack targeting (from the repo root, where
the controller compose project's `bn-migrate` service is defined):

```
docker compose run --rm -T bn-migrate register-source --name cardano --no-normalized --description "Cardano"
# (or via config/sources.json seed-sources, which already includes cardano)
```

## Out of scope

- **N2C (node-to-client) over the Unix socket.** n2n was chosen deliberately; the
  socket path is not used.
