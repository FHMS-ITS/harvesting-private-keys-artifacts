# Architecture overview

The biased-nonce pipeline ingests `(pubkey, signature)` material from many
extractors, recovers private keys from biased or reused signing nonces (the
Hidden Number Problem via lattice reduction), and runs the lattice attack across
a worker fleet of ~1000 CPUs. It is a polyglot system: a Go I/O plane (the `bn`
binary), a Rust attack worker (FFI to flatter/fplll), PostgreSQL as the primary
operational store (with a ClickHouse ledger holding the complete per-attempt store), and RabbitMQ between them.

Vocabulary is defined once in [CONTEXT.md](../../CONTEXT.md) (the [Glossary](../glossary.md)
on this site); the mathematical facts the code relies on are in
[MATH.md](../../MATH.md) (the [Mathematical facts](../math.md) page). This page is the
system-level map; component detail lives in the [reference](../reference/constants.md)
docs.

## System diagram

```mermaid
flowchart LR
    EXT["Extractors\n(Bitcoin, Ethereum, Solana, Cardano,\nDNSSEC, OpenINTEL, TLS, PyPI, APK)"]

    subgraph GoBin["Go binary `bn`\n(one image, flat subcommands)"]
        API["api\ngRPC SubmitBatch + SubmitStream"]
        IW["ingest-worker\nconsume sig.ingest + inline recovery\n+ (curve,r) registry + reuse recovery"]
        SD["schedule-dispatch\npending_schedule to attack.scheduled\n(N replicas)"]
        RH["result-handler\nconsume attack.result"]
        RR["reuse-recovery\n(goroutine in ingest-worker)\ndrain pending_reuse"]
        RS["reuse-solver\n(standalone)\nre-solve oversized reuse cores"]
    end

    subgraph MQ["RabbitMQ"]
        Q1["queue: sig.ingest x N shards\n(pubkey-hash, single consumer)"]
        Q2["queue: attack.scheduled x N shards"]
        Q3["queue: attack.result x N shards"]
    end

    PG[("PostgreSQL (primary store)\nkeys, attack_params, sources,\npending_schedule, pending_reuse,\nnonce_reuse(+members), key_break_class,\npubkeys, signatures")]

    CH[("ClickHouse\nattempts_ledger (every outcome)")]

    ROCKS[("RocksDB\n(curve,r) nonce registry\nembedded in ingest-worker")]

    AW["attack-worker (Rust)\nFFI to libflatter + libfplll\nscales to ~1000 instances"]

    PROM["Prometheus + Grafana"]

    EXT -->|gRPC| API
    API --> Q1
    Q1 --> IW
    IW -->|"ingest tx: insert signatures, inline recovery (k==d, k==h, dup-r,\nsmall-nonce\), (curve,r) reuse classify → enqueue pending_reuse,\ndelta count, UPSERT keys, enqueue FEASIBLE pending_schedule (≥2 sigs),\nkey_break_class"| PG
    PG --> SD
    SD -->|lease pending_schedule axes, embed N-oldest sigs,\nadvance the dual cursor on publish| Q2
    Q2 --> AW
    AW --> Q3
    Q3 --> RH
    RH -->|every attempt row\n(SUCCESS/FAILURE/ERROR)| CH
    RH -->|on recovery: key_break_class,\nUPDATE keys status| PG

    IW -.classify / insert.-> ROCKS
    PG --> RR
    RR -->|shared-nonce / cross-key breaks + key_break_class| PG
    PG --> RS
    RS -->|oversized cross-key breaks + key_break_class| PG

    API -.metrics.-> PROM
    IW -.metrics.-> PROM
    AW -.metrics.-> PROM
    RH -.metrics.-> PROM
    SD -.metrics.-> PROM
```

The path, edge by edge:

- **Extractor → API (gRPC).** `SubmitBatch` (unary) for periodic dumps;
  `SubmitStream` (client-streaming) for live taps. Every request carries a
  `submission_id`, used for tracing only — dedup is structural downstream.
- **API → `sig.ingest` (sharded, single consumer).** The API hashes each validated
  [[bundle]] by pubkey to one of `BN_INGEST_SHARDS` (N) durable classic queues — N broker
  processes lift the single-process accept ceiling — drained by ONE ingest-worker consuming
  every shard. Ingest is never multi-consumer: the global `(curve, r)` nonce registry must
  see every signature (split registries would miss cross-key reuse). Pubkey affinity keeps a
  key on one shard → same-key FIFO / deterministic `ingest_seq`.
- **ingest-worker → PG (one transaction).** Get-or-create `key_id`, run the
  inline-recovery stage (`k==d` / `k==h` / within-bundle dup-`r` / small-nonce
  breaks + the `(curve, r)` registry reuse classify — below), `INSERT … ON
  CONFLICT DO NOTHING RETURNING` (the returned-row count is the exact delta),
  UPSERT `keys`, and — for an active key that gained a signature — enqueue the
  dirty scheduling axes into `bn.pending_schedule` **only where HNP is feasible**
  (a per-source axis at `signature_count ≥ 2`; `@pooled` once it advances), so a
  single-signature key never burns a dispatcher claim on a guaranteed no-op,
  all in one transaction, acked only after commit.
  Scheduling itself is **decoupled**: the
  ingest tx only enqueues `bn.pending_schedule`; a separate service drains it (below), so a
  backfill flood no longer starves the fleet. Detail in
  [database.md](../reference/database.md).
- **schedule-dispatch → `attack.scheduled`.** The standalone, replica-scaled fleet feed
  leases
  `bn.pending_schedule` axes (sharded `key_id % 64`), streams each key's window batches, embeds
  the resolved `AttackParam`s
  and the
  signature window(s) the cell's window mode selects — the oldest `N` in the base `none`
  mode, strided or sliding windows otherwise
  — snapshotted into the job,
  and publishes straight to
  RabbitMQ — advancing a dual per-axis cursor only on a confirmed publish (no outbox table). The
  publish is **transient** for throughput, so the guarantee is at-least-once *on a publish error*
  but **at-most-once across a broker restart** — a confirmed-then-lost message is a bounded,
  re-derivable gap a later `bn schedule` closes, with the attempts ledger as the coverage ground-truth.
  Both fleet-facing queues are
  **sharded** into `BN_QUEUE_SHARDS` (N) classic queues, publishers round-robin;
  each attack-worker consumes only the one
  feed shard it owns (`hash(HOSTNAME:pid) % N`), while result-handlers fan out
  over all N result shards. Backpressure is producer-side: the dispatcher reserves a feed
  shard only while its backlog is below a capacity gate, so a round that would overfill a
  shard backpressures before any signature read; the broker's reject-publish nack is the
  backstop.
- **attack-worker is fetchless.** It reads the dispatcher-embedded signature snapshot
  and inline params, runs each bundled [[attempt]], and holds no database
  connection.
- **result-handler → ClickHouse (+ PG on a recovery, batched).** Unpacks one
  `AttackJobResult` and settles **every** attempt — SUCCESS, FAILURE, ERROR — to the
  ClickHouse `bn.attempts_ledger`;
  on a recovery it
  additionally records the authoritative break to Postgres — `bn.keys.status`
  transition + recovered key + the `bn.key_break_class` HNP row (class + `replay`
  blob) — in one transaction. The common no-recovery settle opens no Postgres
  transaction at all. A SUCCESS is dropped only when the worker's result fails strict
  validation at the queue boundary — a malformed or version-skewed message, rejected
  before settlement rather than silently lost — and that case is made loud
  (`bn_recovery_dropped_total` + a full log). A transient ClickHouse
  write pauses and retries; a structural one fails the handler loud. Idempotent.

The read side is **off the live path**: it is the on-demand `analyze` command
(`pixi run analyze`) — the sole Postgres reader — which recomputes each recovered
key's signing nonces and classifies its bias with the exact decoupled classifier,
writing
both into a **SQLite** file that the loopback-only Flask `dashboard` serves read-only.
The exhaustive
structural correlation-lead hunt does NOT run here — it is the standalone `correlate`
command (`pixi run correlate`). See [Read-side analysis](../reference/analysis.md) and
[the dashboard](../reference/dashboard.md).

## Technology stack

| Technology | Role |
|---|---|
| **Go** | The single `bn` binary: six long-running services — `api`, `ingest-worker`, `schedule-dispatch`, `result-handler`, `reuse-solver` (the Axis-A background solver for oversized reuse cores), and `maintenance` (a dedicated VACUUM loop keeping the hot queue tables small, decoupled from autovacuum) — plus the ops one-shots, all flat subcommands sharing one module and image. Full surface in [cli.md](../reference/cli.md). |
| **Rust** | One workspace, two binaries: the fleet `attack-worker` (the HNP/EHNP math + FFI into `libflatter`/`libfplll`) and the offline `tools` (`calibrate`, `verify-corpus-gen`, `measure-backfill-timing`, and the artifact-evaluation `ae-lattice` / `ae-rung`). See [attack-worker.md](../reference/attack-worker.md) and [calibrate.md](../reference/calibrate.md). |
| **RabbitMQ** | Three durable queue families, each sharded into N classic queues (one classic queue = one broker process; no consistent-hash exchange, client-side hashing). `attack.scheduled`/`attack.result` shard by `BN_QUEUE_SHARDS` round-robin with competing consumers; `sig.ingest` shards by `BN_INGEST_SHARDS` **pubkey hash** with a **single** consumer — the one ingest-worker whose global nonce registry must see every signature. The dispatcher publishes `attack.scheduled` *transient* (at-most-once across a broker restart); `sig.ingest`/`attack.result` stay persistent. |
| **PostgreSQL** | The primary operational store: scheduling state, signatures at 10¹⁰-row scale, and the authoritative break (`bn.keys` + `bn.key_break_class`). Schema in [database.md](../reference/database.md). |
| **ClickHouse** | The attempts ledger: the complete per-attempt store (every outcome), moved out of Postgres to escape its anti-wraparound freeze storms — an `AggregatingMergeTree` the result-handler inserts into and the offline readers aggregate. Schema in [database.md](../reference/database.md). |
| **RocksDB** | An embedded LSM in each `ingest-worker` process holding the `(curve, r)` nonce registry: one entry per distinct nonce point, tagged `OWNER(key_id)` or a pre-seeded small-nonce `SMALL(k)`. Its ~100%-random-key-insert plus near-always-negative-lookup workload runs at ~116K ops/s where a B-tree on the HDD pool served ~30/s. Process-local (exclusive dir lock); crash-rebuild bookkeeping lives in the `bn.registry_state` Postgres singleton. Schema context in [database.md](../reference/database.md). |
| **Protobuf** | Source of truth for inter-process types (`schemas/biased_nonces/v1/`), code-gen'd for Go and Rust via `buf`. Enum constants in [constants.md](../reference/constants.md); contracts in [schemas.md](../reference/schemas.md). |
| **Prometheus + Grafana** | Metrics from every process; one Grafana for ops dashboards. See [observability.md](../reference/observability.md). |

## Cross-cutting design

These hold across the whole system.

- **One job = N attempts across the thresholds an ingest crosses.** Every
  [[attempt]] for one (pubkey, [[scope]]) from a single ingest is bundled into one
  `AttackJob` carrying the resolved params inline, ordered ascending by
  `signature_count`; the worker runs them cheapest-first and stops at the first
  success. One `AttackJobResult` carries the N `AttemptResult`s back. Jobs travel
  **K-per-message** in an `AttackJobBatch` envelope on `attack.scheduled` (results
  likewise in `AttackJobResultBatch` on `attack.result`), so the single-threaded
  worker amortizes its publisher-confirm + feed-ack across the batch and the broker's
  per-message delivery fan-out drops ~K×.
  The two
  scope axes (per-source and `@pooled`) stay separate jobs.
- **Scheduling is decoupled from the ingest path**. The ingest tx
  only enqueues `bn.pending_schedule`; the standalone **schedule-dispatch** service drains it,
  embeds, and publishes the windows straight to `attack.scheduled`, owning the monotonic dual
  cursor on `bn.keys` (`last_scheduled_signature_count` ordinal + `dispatched_through_seq` seq).
  Decoupling keeps a backfill flood from starving the fleet and moves the megakey window scans
  off the synchronous ingest transaction; the emitted windows are byte-identical to the old
  inline emit.
- **Workers attack the N oldest signatures**, ordered by an immutable
  `ingest_seq` the ingest-worker assigns and the dispatcher sorts on.
- **Idempotency is structural.** The `bn.signatures` `UNIQUE (key_id, r,
  msg_hash)` PK plus the same-transaction delta count give signature-level dedup
  and an exact count with no separate submissions table; a re-delivered SUCCESS
  never re-breaks a recovered key (the result-handler's active-status guard), and the
  per-attempt ledger merges by natural key in ClickHouse.
- **Inline recovery is a whole ingest-worker stage, not just a dup-`r` probe.**
  Before the insert the worker runs every cheap exact break on the bundle, each
  writing its own `bn.key_break_class` row and (first-write-wins) flipping an
  ACTIVE key to `BROKEN`: **`k == d`** (single sig, `r` matches the pubkey
  encoding), **`k == h`** (single sig, nonce == message digest), a
  **within-bundle duplicate `r`** (an in-memory pair scan recovers `k` in
  microseconds), and a **small nonce** (`k < 2^32`) — the last detected inline
  against a 32-bit Bloom + BSGS confirm for the six non-brainpool curves
  (the three
  brainpool curves are deprecated and have no small-nonce path). The `bn.keys.status`
  column is coarse (`ACTIVE`/`BROKEN`); the recovery cause(s) accumulate as
  separate `bn.key_break_class` rows.
  A broken key
  schedules nothing further — the dispatcher skips a non-ACTIVE axis.
- **Cross-key / cross-bundle nonce reuse is detected inline and recovered
  event-driven, both inside the ingest-worker.** The per-key dup-`r` scan cannot
  see a nonce shared across *different* keys (or one key across *different*
  bundles), so every bundle's nonce points are classified against an embedded
  `(curve, r)` **RocksDB** registry;
  a genuine
  collision is enqueued to `bn.pending_reuse`, and a co-resident recovery
  goroutine drains it off a `LISTEN` doorbell, breaking shared-nonce stars and
  cross-bundle reuse.
- **Validation is split by boundary.** The gRPC ingest API runs full `Bundle`
  validation — curve/algo set, source registered in `bn.sources`, exact per-curve
  pubkey and `(msg_hash, r, s)` widths, ≥1 signature, no `@`-sentinel source — as
  the untrusted extractor boundary. The ingest-worker re-checks only structurally
  at the queue-payload boundary (supported `(algo, curve)` pairing, required
  fields present, no sentinel source), since the API already enforced the
  business rules. The `(algo, curve)` pairing rules live in
  [database.md](../reference/database.md). Neither boundary
  **cryptographically verifies** a signature — no `(r, s)` is checked against its
  `msg_hash` and pubkey. The pipeline trusts each extractor to emit valid signatures;
  verifying every one would
  add an O(n) scalar-multiplication on the ingest hot path, and recovery is
  self-checking regardless — a candidate key is accepted only when `d·G == pubkey`, so a
  bad signature wastes an attempt but never yields a wrong key.
- **Per-source primary scope, pooled-lazy activation.** Attempts schedule on a
  per-`(pubkey, source)` axis and a cross-source `@pooled` axis that activates
  when `source_count ≥ 2`.
- **Chain extractors extract canonical at tip, no finality lag**, with reorg
  variants caught via a per-chain `(height, block_hash)` ring buffer; identical
  duplicates collapse on the signatures PK, distinct reorg content lands as
  distinct rows.
- **Schemas are first-class.** Protobuf in `schemas/biased_nonces/v1/`,
  code-gen'd into every consumer; no implicit dict shapes cross the queues.
- **Strict correctness applies to every component.** See [CLAUDE.md](../../CLAUDE.md)
  "Strict correctness".
