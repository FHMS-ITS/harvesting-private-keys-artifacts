# Database

**PostgreSQL is the primary store**, with **one
deliberate exception**:
the per-attempt store is a ClickHouse ledger
(`bn.attempts_ledger`, in the ClickHouse section below) that now holds **every**
outcome (SUCCESS included). Postgres holds the
mutable per-`(pubkey, source)` scheduling state (`bn.keys` — which also carries the
recovered private key + the `ACTIVE→BROKEN` flip, the authoritative break), the tuning ladder
(`bn.attack_params`), the source registry (`bn.sources`), the per-key
recovery-profile + provenance table (`bn.key_break_class`; migration 0038, which
replaced the retired `bn.recoveries` sidecar), the pubkey surrogate dimension
(`bn.pubkeys`), and the signature heap (`bn.signatures`) — of `0001_init.sql`'s
original nine baseline tables (`bn.attempts` dropped by migration `0043` for the
ClickHouse ledger, `bn.recoveries`
dropped by migration `0040`, `bn.attack_outbox` and `bn.pending_jobs` by `0036`/`0037`), all under
the `bn` namespace and created by the embedded `bn migrate` command (see
[Migrations](migrations.md)): the consolidated baseline
`deploy/migrations/postgres/0001_init.sql` plus incremental migrations
(`0002`–`0054`). A later migration adds the on-demand-dispatch provenance sidecar
`bn.experiments` / `bn.experiment_jobs` (`bn experiment`),
which is not part of this baseline catalog. (Windowed attack results — live-slide
and the retroactive `bn schedule` — fold cumulatively into a single ledger cell, not a
separate ledger; the former sweep run registry was dropped by migration `0028`,
and its sweep-scoped `bn.sweep_attempts` ledger earlier by `0019`.)

Column vocabulary follows the [Glossary](../glossary.md): `signature_count`,
`bias_type`, `bias_position`, `reduction`, `eliminate_alpha`, and so on. The
enum integer codes the `SMALLINT` columns carry (`status`/`KeyState`,
`bias_type`, `bias_position`, `outcome`, `curve`, `algo`) live in
[Constants](constants.md), which the migration `CHECK` constraints pin.

## PostgreSQL (`bn` schema)

### `bn.keys`

Per-`(pubkey, source)` scheduling state. Hash-partitioned 64-way on `pubkey`
(`bn.keys_0` … `bn.keys_63`); at ~1 B keys each partition holds ~16 M rows, and
PostgreSQL routes queries on the parent `bn.keys` by hash. The PK must include
the partition key, and every `(pubkey, source)` is its own scheduling-state row,
so it is `(pubkey, source)`. Pubkey-level fields (`curve`, `algo`, `status`,
`recovered_private_key`, `metadata`) are denormalized across the per-source rows;
status transitions are multi-row `UPDATE`s `WHERE pubkey=$1`. The `@pooled`
sentinel `source`
models the cross-source attack scope: when a pubkey reaches `source_count >= 2`,
ingest inserts a `(pubkey, '@pooled')` row tracking the pooled `signature_count`
+ watermark independently of the per-source rows.

| Column | Type | Notes |
|---|---|---|
| `pubkey` | `BYTEA` | SEC1-compressed; PK part. Any curve width (33/49/67 B). |
| `source` | `TEXT` | Registered `bn.sources` name or the `@pooled` sentinel; PK part. |
| `curve` | `SMALLINT` | Mirrors the proto `Curve` enum int. |
| `algo` | `SMALLINT` | Mirrors the proto `Algo` enum int. |
| `signature_count` | `BIGINT` | Signatures stored for this `(pubkey, source)`. Default 0. |
| `last_scheduled_signature_count` | `INT` | Highest count already scheduled; drives threshold-crossing + backfill. Default 0. |
| `status` | `SMALLINT` | `KeyState` ([Constants](constants.md)), collapsed to `ACTIVE=1` / `BROKEN=2` by migration 0040 (`keys_status_chk CHECK (status IN (1, 2))`). Default 1 (`ACTIVE`). The recovery **cause(s)** live in `bn.key_break_class.class`, not here. |
| `recovered_private_key` | `BYTEA` | Set on a successful recovery; otherwise NULL. |
| `metadata` | `JSONB` | Key-level provenance. Default `{}`. |
| `created_at` / `updated_at` | `TIMESTAMPTZ` | Default `now()`. |

There is no `EXHAUSTED` status — "tried everything" is a derived query against
`last_scheduled_signature_count` and the per-cell signature-count CAP (in the
default `config` mode the overhead-law formula computed from
`config/attack-params.json`; only in `tuned` mode the active `bn.attack_params`
rows — see [`bn.attack_params`](#bnattack_params) below).

Partial index `idx_keys_recovered` on `(status, pubkey) WHERE status > 1`
(migration 0004) serves the Operator Overview / Lab-screen recovered-keys tiles
(total `count(DISTINCT pubkey)` broken) without seq-scanning this multi-million-row
table. Recovered/broken keys are rare, so the index stays tiny; `status` leads so the
`status = 2` (`BROKEN`) predicate is index-served, `pubkey` second makes the
`count(DISTINCT pubkey)` index-only. Since migration 0040 collapsed `status` to
`ACTIVE`/`BROKEN`, the **per-cause** recovery tiles group `bn.key_break_class.class`
instead of a per-cause `status` code.

### `bn.attack_params`

The tuning ladder. This table backs **only the seeded scheduler frontier for
`tuned` mode** (`--attack-params-source=tuned`); in the default `config` mode the scheduler
computes the overhead-law formula directly from `config/attack-params.json`
and this table is unused. Nothing references rows by `id` — the attempts ledger is
self-describing and the resolved params ride the `AttackJob` inline. **Rows are
immutable**; re-tuning inserts a new row (new `id`) and flips the previous
matching row's `active` to `false`. At most one active row exists per `(curve,
algo, bias_type, bias_position, signature_count, normalized)` cell — `normalized`
is part of the cell key, so a raw and a normalized zero prefix/suffix
cell carry independently-tuned `bias_size` (and a correspondingly different
derived `centering`); common and offset cells are raw-only.

| Column | Type | Notes |
|---|---|---|
| `id` | `UUID` | Primary key, `gen_random_uuid()`. |
| `curve`, `algo` | `SMALLINT` | Proto enum ints. |
| `bias_type` | `SMALLINT` | `BiasType` ([Constants](constants.md)). |
| `bias_position` | `SMALLINT` | `prefix=1`/`suffix=2`/`offset=1000+bit_offset` ([Constants](constants.md)). |
| `bias_size` | `INT` | Biased bits. |
| `signature_count` | `INT` | Signatures drawn per attempt. |
| `reduction` | `TEXT` | `flatter` \| `lll` \| `bkz`. |
| `reduction_params` | `JSONB` | Reduction-specific tuning. Default `{}`. |
| `eliminate_alpha` | `BOOLEAN` | HNP construction option. (`centering` and `reconcile_orientation` are not stored — they are derived per-param by the scheduler and stamped on the `AttackJob`.) |
| `normalized` | `BOOLEAN` | The scheme's `±k` convention, matching `bn.sources.normalized`. Cell-key dimension: the scheduler routes a zero prefix/suffix attack to the row matching its source's `normalized`, and a common (any position) or offset (incl. zero-offset) attack always to the raw (`false`) row. |
| `active` | `BOOLEAN` | Visibility flag. Default `true`. |
| `created_at` | `TIMESTAMPTZ` | Default `now()`. |

Partial **unique** index `idx_attack_params_active` on `(curve, algo,
normalized, bias_type, bias_position, bias_size, signature_count) WHERE active =
true` (promoted to `UNIQUE` in migration 0003) serves the ingest-worker's
threshold-crossing lookup (which filters on the resolved `normalized` per bias
class, then groups per class to find each bias's breakover and the class CAP). The
shape is the full cell key because the dense grid lifts the active row
count per `(curve, algo)` from tens to thousands. `UNIQUE` makes the active-set
invariant — at most one active row per this full key — a DB constraint rather than
a seed-loader convention, so a bulk
[`bn params activate`](runbook.md#toggling-attack_params-bn-params) can't resurrect
a colliding row and silently double-count. This is the scheduler-correctness key
(incl. `bias_size`); the looser collapse policy (one bias per count) is a
seed-loader choice, not this constraint, so the dense `--no-collapse` grid stays
legal.

`avg_time_seconds` is **not** a column:
the retired tuner emitted it in its JSONL, but it is a producer artifact the
scheduler and worker never read, so it is never loaded into the DB. `centering`
and `reconcile_orientation` are likewise not stored — the scheduler derives them
per-param from `(bias_type, bias_position, normalized)` and stamps them on the
`AttackJob`.

Loaded by [`bn seed-attack-params`](#seeding-attack-params).

### `bn.sources`

Extractor registration. Referenced by `bn.signatures.source`.

| Column | Type | Notes |
|---|---|---|
| `source` | `TEXT` | Primary key, e.g. `bitcoin-mainnet`. |
| `normalized` | `BOOLEAN` | `true` = the scheme's `±k` convention (low_s for ECDSA, even-Y for BIP340 Schnorr); `false` = raw. |
| `description` | `TEXT` | Free text. |
| `registered_at` | `TIMESTAMPTZ` | Default `now()`. |

### `bn.source_stats`

Per-source volume rollup for the public **Lab screen** dashboard
(`lab-screen.json`; see [Observability](observability.md)). One row per real
extractor source (the `@pooled` sentinel is excluded — its `bn.keys.signature_count`
double-counts a pubkey's cross-source signatures).

| Column | Type | Notes |
|---|---|---|
| `source` | `TEXT` | Primary key. No FK to `bn.sources` — a display cache must not fail ingest on an unregistered source. |
| `signatures` | `BIGINT` | Total signatures ingested under this source. |
| `keys` | `BIGINT` | Distinct `(pubkey, source)` keys seen for this source. |
| `updated_at` | `TIMESTAMPTZ` | Default `now()`; bumped on each maintenance write. |

`sum(signature_count)` / `count(*)` over `bn.keys` grouped by source is a full
scan of the (heading-to-~1B-row) partitioned table — a measured ~61 s, unrunnable
on a 30 s-refresh wall panel (`idx_keys_recovered` only serves the cheap
`status > 1` recovered counts). So this rollup is maintained incrementally: each
committed bundle's per-source `(new-signatures, new-key-rows)` delta is accumulated
in memory by `ApplyIngest` **after** its commit and flushed to the table
asynchronously by the ingest worker (a 2 s ticker plus a final flush at shutdown) —
**not** inside the ingest transaction. Maintaining it in-tx made the single
per-source row a global ingest mutex that serialised a hot single-source backfill
across the whole fleet. The rollup is therefore
eventually consistent (≤ one flush interval; a hard crash loses at most the deltas
since the last flush) — a rebuildable cache, repaired exactly by `reconcile`. It
counts only real sources; the `@pooled` row inserted on pooled activation is not
counted.

Seed / repair with `bn source-stats reconcile`, which rebuilds every row from
`bn.keys` (the one-time seed of the pre-existing backlog — the incremental counter
only sees bundles applied after the table exists — and the drift-repair tool). It
full-scans `bn.keys`, so run it **with the ingest worker stopped** (a graceful stop
flushes its rollup accumulator first, so the rebuild starts from a settled table;
otherwise the next flush adds unflushed deltas on top of the rebuilt values, and a
concurrent ingest races the snapshot). The dashboard's per-source table
reads this rollup for `keys`/`signatures` and joins the live index-served
`count(DISTINCT pubkey) … WHERE status > 1` for `recovered`.

### `bn.schedule_cursor`

Resume cursor for `bn schedule` (renamed from `bn.schedule_backfill_cursor` by migration `0027`),
the explicit retroactive scheduler for a bulk-backfilled population. One row per
`(curve, algo, source)` axis (the PK) holding `last_key_id` — the largest
`bn.pubkeys.key_id` fully scheduled so far. The command pages the axis's ACTIVE
keys with `key_id > last_key_id` in ascending order (oldest first) and flushes the
cursor **per key-page** once that page's chunks publish, so an interrupted run re-does
at most one page of keys. This cursor is the **only** idempotency mechanism for the
windowed path — there is no per-cell attempt dedup: a completed run sits
at the axis end and a re-run exits **loud** (`axis fully scheduled; --reset to
re-apply the current window-mode`), while `bn schedule --reset` restarts from the
oldest key and re-applies each row's current `window_mode`. New keys ingested after
a run carry a larger `key_id` and are picked up next time.

### `bn.pending_schedule`

The durable, deduped **live-scheduling** work-queue (migration `0032`),
the scheduling twin of `bn.pending_reuse`. PK `(key_id, source)`, where `source` is a
registered name or the `@pooled` sentinel. For each dirty scheduling axis `ApplyIngest`
inserts a row here via `INSERT … ON CONFLICT DO NOTHING`, **but only where HNP is feasible**
— a per-source axis once its `signature_count ≥ 2`, `@pooled` once it advances — so a
single-signature key never enqueues an axis the dispatcher could only finalize as a no-op.
A burst of K bundles for one axis still collapses to a **single** row,
removing the per-bundle scheduling write-amplification, all while
holding the axis's `bn.keys` `FOR UPDATE` lock. It fires **no** in-tx `NOTIFY` — that
would take a database-wide `PreCommit_Notify` lock serializing every ingest commit; instead
the ingest worker Signals a debounced `ScheduleNotifier` **after** the commit, coalescing the
wake to one `NOTIFY schedule` per ~100 ms. The standalone
`bn-schedule-dispatch` worker **leases** a shard's rows (`claimed_at`/`claim_id`, sharded
`key_id % 64`, `FOR UPDATE SKIP LOCKED`, migration `0034`), streams the axis's new windows
over the `(last_scheduled, count]` delta, embeds the N-oldest signatures, publishes them
straight to `attack.scheduled`, and advances the **dual** cursor it owns on `bn.keys`
(`last_scheduled_signature_count` ordinal + `dispatched_through_seq` seq) on a confirmed
publish; a finished axis has its claim deleted, while a mega-key keeps its lease and yields
between window batches. The row is authoritative and the lease bounds crash recovery; the
`NOTIFY` is only a latency optimization over the worker's startup drain + poll fallback.

### `bn.key_break_class`

Per-key recovery **profile + reproduction provenance** (migration 0038); the sole
recovery record since migration 0040 dropped `bn.recoveries`. A recovered key
**accumulates** a multi-cause profile — one row per `(pubkey, source, class)`, so a
key that broke by more than one path carries several rows, unlike the old
single-cause `bn.recoveries`. It is recorded **where the recovery is made** rather
than reconstructed offline: the result-handler writes the HNP
class on a `SUCCESS` job; the ingest-worker writes `k == d`, `small-nonce`, `k == h`
(nonce-is-hash), `k == qx` / `k == qy`, dup-nonce, and small-private-key classes under the ingest source;
and the event-driven reuse recovery worker writes the `shared-nonce` / cross-key classes.

Class codes reuse the retired `recovery_cause` numbering verbatim: `1=hnp`,
`2=intra_key_reuse` (duplicate-nonce), `3=k_eq_d`, `4=cross_key_reuse`
(shared-nonce), `5=small_nonce`, `6=k_eq_h` (nonce-is-hash), `7=k_eq_qx`, `8=k_eq_qy`
(nonce == a pubkey coordinate), `9=small_privatekey` (`min(d, n−d) < 2³²`) — pinned by
`key_break_class_class_chk CHECK (class IN (1..9))` (widened from `1..6` by migration
0045 and to `1..9` by `0053`) and mapping 1:1 to the Go `BreakClass` enum ([Constants](constants.md)).

`replay` is the per-`(pubkey, source, class)` **reproduction blob** (JSONB): the
winning window's `(r, msg_hash)` signature set, each with its per-nonce orientation
(`as_is` / `negated`), plus the winning bias cell and reduction params for HNP. It
makes a break reproducible (re-run the exact winning window and reductions) and is the
[classifier](analysis.md)'s orientation anchor — but it is **provenance only**, never
the characterisation (the exact classifier re-derives the bias empirically).
Degenerate/reuse classes whose reproducing pair spans bundles carry `replay = NULL`;
the classifier reconstructs the pair from `bn.signatures` / `bn.nonce_reuse_members`.
The recovered private key `d` is **not** here — it lives in
`bn.keys.recovered_private_key`.

| Column | Type | Notes |
|---|---|---|
| `pubkey` | `BYTEA` | Compressed SEC1 pubkey of the recovered key. PK part. |
| `source` | `TEXT` | The recovering scope — a registered `bn.sources` name or the `@pooled` sentinel. PK part. |
| `class` | `SMALLINT` | The recovery cause / vulnerability class: `1=hnp`, `2=intra_key_reuse`, `3=k_eq_d`, `4=cross_key_reuse`, `5=small_nonce`, `6=k_eq_h`, `7=k_eq_qx`, `8=k_eq_qy`, `9=small_privatekey`. `NOT NULL`, `CHECK (class IN (1..9))`. PK part. |
| `replay` | `JSONB` | Reproduction blob (winning `(r, msg_hash)` set + per-nonce orientation + bias/reduction params); `NULL` for a cross-bundle degenerate/reuse class. |

Primary key `(pubkey, source, class)`. FK-free: pre-launch there is no committed
data, and readers join on the `(pubkey, source)` content key, not a surrogate.

### The nonce registry, `bn.pending_reuse`, `bn.nonce_reuse`, `bn.nonce_reuse_members`, `bn.cross_key_member`

The `(curve, r)` nonce registry and its reuse ledger:
a nonce point shared across
**different** keys — or the same key across **different** bundles — is invisible to the
per-key dup-r probe (the `bn.signatures` PK leads with the partition key `key_id`).
Detection is instead an invariant against the registry, and recovery is event-driven off a
durable queue — no `received_at` tailing, no cursor.

- **The registry itself is NOT a Postgres table.**
  It lives in an embedded RocksDB
  LSM in the ingest-worker process: the workload is ~100% random-key inserts plus a
  near-always-negative existence check, which a B-tree on the HDD pool served at ~30
  inserts/s and an LSM serves at ~116K ops/s. One entry per distinct nonce point, tagged
  either `OWNER(key_id)` — the first real key that used it — or `SMALL(k)`, a small-nonce
  point (`r = x(k·G)`). The at-ingest
  classify is a batched get-or-insert that returns the stored tag, telling small-nonce from
  graph-reuse in one op. (The `bn.registry_seed` readiness marker that once gated startup on a
  self-seed of these `SMALL(k)` points is **retired** — its only production populator was
  brainpool, deprecated — and migration `0048` drops the table. Any `SMALL(k)` entries an
  already-seeded store still holds are decoded and recovered as before.)
- **`bn.registry_state`** — singleton marker (migration `0041`) recording whether the
  registry owes a rebuild: `needs_rebuild`, `running`, `host_boot_id`. The registry runs
  `sync=false`, so a crash can lose an un-flushed entry whose signature is committed — but
  only a *host* crash can: the WAL reaches the OS page cache on every write and RocksDB
  replays it on the next open, so a process death loses nothing. A boot therefore owes a
  full-corpus rebuild iff `needs_rebuild OR (running AND host_boot_id <> <current boot id>)`.
  **Any path that empties the registry must set `needs_rebuild` first** — a marker claiming
  the registry is whole over an emptied store lets the next boot skip the repair entirely.

  `bn.nonce_seen`, the Postgres table this registry replaced, was **dropped** by migration
  `0042`.
- **`bn.pending_reuse`** — the durable, deduped recovery work-queue, PK `(curve, r)` (so a
  shared-nonce star — one `r`, N keys — is one row). Ingest enqueues each genuine collision (`ON CONFLICT DO NOTHING;
  NOTIFY reuse`); the recovery worker drains it with `FOR UPDATE SKIP LOCKED` and deletes
  the row after solving its component. The queue — not the notification — is authoritative.
- **`bn.nonce_reuse`** — one row per detected `(curve, r)` collision. `kind` discriminates
  `1=intra-key` (one key signed twice under one r), `2=cross-key` (≥2 distinct keys),
  `3=mixed`. Carries `member_count`, `distinct_key_count`, `detected_at`. PK `(curve, r)`.
- **`bn.nonce_reuse_members`** — the bipartite collision-edge store: the colliding
  signatures by content identity `(curve, r, pubkey, source, msg_hash)`, with a `recovered`
  flag. `idx_nonce_reuse_members_pubkey` is a **covering `(pubkey, curve, r)`** index
  (migration `0046`) so the recovery worker's component BFS step (key → its shared nonces)
  is index-only.
- **`bn.cross_key_member`** — a pubkey-keyed index of a key's genuine **cross-key** reuse
  groups only, PK `(pubkey, curve, r)` (migration `0047`). It answers "which cross-key groups
  is this key on?" in O(cross-key groups) — a handful even for a mega-key that reused one
  nonce millions of times intra-key. Two mega-key defects read it: the **broken-key
  re-enqueue** (a broken key levers only its *cross-key* groups, never its intra-key star) and
  the **known-key BFS prune** (an already-broken key is followed only along its cross-key
  nonces). Populated as a strict superset of every key's cross-key groups: the newcomer at
  ingest, all members of a point at drain (in the component walk, once every edge
  materializes), and a one-time bootstrap over the existing graph in migration `0047`.
  Intra-key groups never get a row.
- **`bn.reuse_solver_state`** — the background reuse solver's durable stuck-state, PK
  `component_root` (the component's canonical minimum nonce point), with `edge_count` and
  `attempted_at` (migration `0049`). Written only when the solver leaves a component
  STUCK (its ±k sign search exceeded even the day-long budget), so a restart does not re-burn the
  budget on a genuinely-infeasible core every boot: it is re-attempted only when the component's
  edge count grows (new data may unstick it). The common case — every component seeds within
  budget — never writes a row.

Cross-key reuse is also a recovery lever: a known partner reveals the shared nonce and
breaks the other keys (`status = BROKEN`, `bn.key_break_class.class = 4`
cross-key-reuse); see
[MATH.md](../math.md) (cross-key shared-nonce recovery). When **no** partner is known, the
recovery worker still recovers keys in *cyclic* reuse clusters by solving the bipartite
(pubkey ↔ r) graph as a linear system — a **gain-graph** solve in O(V+E) with no fill-in, so a hub key on thousands of nonces is a single node, not a dense clique. The inline drain
still caps the component it solves (`--reuse-max-component-nodes`) to keep its transaction short;
the **`bn-reuse-solver`** background container re-solves the oversized cores that exceed the cap
(the ~96k historically-skipped keys) off the hot path with no cap and a large budget, tracking any
genuinely-over-budget component in `bn.reuse_solver_state`. Completeness is incremental — a broken
key re-enqueues its **cross-key**
groups (via `bn.cross_key_member`), so a later drain re-solves them with the new lever, no
global rescan. A concurrent break of one of a point's members is serialized against that
point's empty-drain delete (the drain locks the claimed point's member keys `FOR SHARE`), so
the lever is never lost to a write-skew. See
[MATH.md](../math.md) (cross-key cycle recovery).

## Signatures and the pubkey dimension (PostgreSQL)

The signature heap and the pubkey surrogate dimension. `bn.signatures` is
hash-partitioned 64-way (on `key_id`), matching `bn.keys`. (The per-attempt history
moved out of Postgres to the ClickHouse `bn.attempts_ledger` — `bn.attempts` was
dropped by migration `0043`.)

### `bn.pubkeys`

Pubkey surrogate-key dimension. The `key_id` surrogate normalizes the repeated
33–67-byte pubkey out of the 10¹⁰-row signatures heap. Unpartitioned (a
partitioned table can't carry both a PK on `key_id` and a UNIQUE on `pubkey`).
Ingest get-or-creates via `INSERT … ON CONFLICT (pubkey) DO NOTHING` then `SELECT
key_id`.

| Column | Type | Notes |
|---|---|---|
| `key_id` | `BIGINT GENERATED ALWAYS AS IDENTITY` | PK surrogate. |
| `pubkey` | `BYTEA` | SEC1-compressed (Edwards point encoding for EdDSA); any curve width. `UNIQUE`. |
| `curve` | `SMALLINT` | `Curve` ([Constants](constants.md)); Weierstrass 1-7, Edwards 8-9. `CHECK (curve BETWEEN 1 AND 9)` (migration 0007 widens to admit Edwards). |
| `algo` | `SMALLINT` | `Algo` ([Constants](constants.md)). `CHECK (algo IN (1, 2, 3))`. |

### `bn.signatures`

Signature store. The primary key `(key_id, r, msg_hash)` **is** the dedup
constraint (eager at insert — `INSERT … ON CONFLICT DO NOTHING`), **and** serves
the dup-`r` probe via its `(key_id, r)` prefix. The dispatcher's N-oldest fetch uses
`idx_signatures_key_seq` on `(key_id, ingest_seq)` (migration `0035`), and per-source fetches
use `idx_signatures_key_source_seq` on `(key_id, source, ingest_seq)` (migration `0029`). There
is no PG dedup table. This — with the ingest-worker's same-transaction delta count —
gives signature-level idempotency.

| Column | Type | Notes |
|---|---|---|
| `key_id` | `BIGINT` | References `bn.pubkeys.key_id` by invariant (no FK). PK part. |
| `r`, `s`, `msg_hash` | `BYTEA` | Big-endian components. `r`, `msg_hash` are PK parts. |
| `source` | `TEXT` | FK-free; registered `bn.sources` name. |
| `received_at` | `TIMESTAMPTZ` | Default `now()`; µs granularity. |
| `ingest_seq` | `BIGINT` | Immutable age ordinal. |
| `metadata` | `JSONB` | Per-signature provenance from `Signature.metadata` (migration `0005`). **Nullable**: `NULL` (not `{}`) when the source sent none, so metadata-less signatures cost nothing on the heap. Populated by **both** live ingest and `bn backfill` — and backfill forwards every legacy msgpack sig key **generically**, so a source that was both backfilled AND live-extracted carries two key grammars for the same field (first-writer-wins on the `(key_id,r,msg_hash)` PK, so neither overwrites the other). See the per-source grammar note below; a consumer must read across the alternatives. |

**Per-source `metadata` grammar (the two-grammar reality).** The store never rewrites metadata (`ON CONFLICT DO NOTHING`), so historical backfill grammars persist alongside live ones. Extractors were aligned so a source is either single-grammar or resolvable by a common key:

| Source | Backfill grammar | Live-extractor grammar | txid accessor | block accessor |
|---|---|---|---|---|
| `bitcoin` | `{blk, tx, sp, ht, t}` | `{txid, blk, sp, ht}` | `coalesce(->>'txid', ->>'tx')` | `->>'blk'` (both) |
| `eth-mainnet` | `{blk, id}` | `{blk, id}` (+`a`/`c` for EIP-7702) — extractor emits the backfill keys, so **one** grammar | `->>'id'` | `->>'blk'` (both) |
| `cardano` | `{kind, ts, txid}` | `{k, s, tx, m}` — extractor emits `tx` (not `t`, which would collide with Bitcoin's `t` timestamp) | `coalesce(->>'txid', ->>'tx')` | — (Cardano has no block number; `s`/`ts` is slot/derived-time) |
| `solana` | — (live-only) | `{s, t, m}` (+`k`,`+i`) | `->>'t'` | — (`s` is slot) |

`bitcoin`/`cardano` are genuinely mixed (backfilled **and** live-extracted). `eth-mainnet` was backfill-only, so aligning the live extractor to the backfill grammar keeps it single-grammar going forward. `t` as a txid key is Solana-only (on Bitcoin `t` is the block median time), so a generic `->>'t'` txid fallback is unsafe.

For the EdDSA producers (`solana`, `cardano`, and the live DNSSEC/OpenINTEL extractor), the live grammar additionally carries **`m` = `hex(M)`**, the raw signed message. Unlike the free-form provenance keys above, `m` is **required** for every EdDSA signature and **cross-checked at ingest** (the validator recomputes the challenge `e` and the k==h candidate from it) — load-bearing state, not strippable provenance.

Primary key `(key_id, r, msg_hash)`.

The `Signature` wire type also carries an EdDSA-only `eddsa_nonce_hash` field (the
curve-aware dropped-prefix nonce candidate `droppedPrefixNonce(M)` — LE-reduced
`SHA512(M)` for Ed25519, `SHAKE256(M, 114)` for Ed448, `mod L`): it is
consumed inline by the ingest `k == h` (nonce-is-hash) check and is **not** persisted
to this table. ECDSA/Schnorr reuse the stored `msg_hash` as the candidate, but EdDSA's
`msg_hash` is the post-nonce challenge `e`, so the extractor supplies this separate
field (present iff `algo == EDDSA`). The raw signed message `M` itself **is** persisted,
as `metadata["m"] = hex(M)` (see the grammar table above): at ingest the validator
recomputes and cross-checks both `e == challenge(M)` and `eddsa_nonce_hash ==
droppedPrefixNonce(M)` from it, so the candidate is reproducible from the
persisted `M` — **not** from a transaction id (`M` is not always a txid; for DNSSEC it
is the signed RRset).

### `bn.attempts` (dropped)

**Dropped by migration `0043`**.
The per-attempt store is now the ClickHouse `bn.attempts_ledger` (below), which holds
**every** outcome — SUCCESS, FAILURE, ERROR. Postgres keeps only the authoritative
break: `bn.keys` (`status` + `recovered_private_key`) and `bn.key_break_class` (the HNP
`class` + `replay` blob). `bn.attempts` had no remaining reader or writer once SUCCESS
moved to the ledger and the break stayed on `bn.keys`. Its partial indexes
`idx_attempts_success` (migration `0002`) and `idx_attempts_error` (migration `0006`)
went with it; the Operator Overview recovery panels now read `bn.key_break_class` and
the ERROR breakdown reads the ClickHouse ledger (see [Observability](observability.md)).

The transient `bn.attempts_archived` table and its `bn migrate-attempts-to-ch`
cutover tooling are also gone — see [Migrations](migrations.md).

## ClickHouse — the attempts ledger

The **complete per-attempt store** lives in ClickHouse, not Postgres
(the FAILURE/ERROR bulk moved first,
then SUCCESS, and `bn.attempts` was dropped): the historical Postgres `bn.attempts` was the
largest PostgreSQL table (~2.24 B rows / ~805 GB) and its anti-wraparound freeze
storms were a direct fleet-starvation cause. Nothing reads it at row granularity on
the hot path (scheduling is driven by the `bn-schedule-dispatch` worker off
`bn.pending_schedule` and the dual `last_scheduled_signature_count` / `dispatched_through_seq`
cursor),
and its accumulation is eventual and non-transactional, so it is the one ledger
movable out of the single Postgres store. **Every** outcome now settles here; the
recovered private key and winning offset are deliberately **not** ledger columns
(sensitive/authoritative — they live in Postgres `bn.keys` / `bn.key_break_class`).
The store is created by
`bn migrate-ch` (see [Migrations](migrations.md)); the connection is `BN_CH_URL`.

### `bn.attempts_ledger`

The per-cell attempt ledger — **every** outcome (SUCCESS/FAILURE/ERROR) — an
**`AggregatingMergeTree`** keyed by the 7-column natural key
`(pubkey, source, bias_type, bias_position, bias_size, signature_count, normalized)`.
The result-handler inserts **one delta row
per attempt** (plain values — `SimpleAggregateFunction` needs no `-State`
combinator); rows sharing the natural key **collapse at merge**. Reads MUST
`GROUP BY` the key and re-apply the per-column aggregate, because a bare `SELECT`
returns the un-merged per-insert rows.

| Column | Type | Notes |
|---|---|---|
| `pubkey` | `String` | Target key. Sorting-key part. |
| `source` | `LowCardinality(String)` | Registered name or `@pooled`. Sorting-key part. |
| `bias_type` | `Int8` | `BiasType` ([Constants](constants.md)). Sorting-key part. |
| `bias_position` | `Int32` | `prefix=1`/`suffix=2`/`offset=1000+bit_offset` ([Constants](constants.md)). Sorting-key part. |
| `bias_size` | `Int32` | Biased bits. Sorting-key part. |
| `signature_count` | `Int32` | Signatures attempted. Sorting-key part. |
| `normalized` | `Bool` | Orientation. Sorting-key part. |
| `wall_time_us` | `SimpleAggregateFunction(sum, Int64)` | **Cumulative** reduction + decode time over every attempt on the cell. |
| `reductions` | `SimpleAggregateFunction(sum, Int64)` | **Cumulative** lattice-reduction count (windowed `windows_tried`, else 1). |
| `completed_at_ms` | `SimpleAggregateFunction(max, Int64)` | Last touch (`max`). |
| `outcome` | `SimpleAggregateFunction(min, Int8)` | `min` over `{SUCCESS=1, FAILURE=2, ERROR=3}` — **SUCCESS-precedent** (min-sticky): a cell that *ever* recovered reads `SUCCESS`; otherwise it reads `ERROR` only if *every* attempt errored, else `FAILURE` (the coverage-correct "was this cell ever genuinely tested"). `argMax` is not a valid `SimpleAggregateFunction`, so `min` — which gives SUCCESS(1) precedence for free — is a deliberate departure from Postgres's old latest-wins. |
| `curve` | `SimpleAggregateFunction(any, Int8)` | Effectively constant per key (`any`). |
| `algo` | `SimpleAggregateFunction(any, Int8)` | Effectively constant per key (`any`). |
| `job_id` | `SimpleAggregateFunction(anyLast, UUID)` | The most recent bundling job (`anyLast`). |
| `error_message` | `SimpleAggregateFunction(anyLast, Nullable(String))` | The most recent raw worker error (`anyLast`). |

Sorting key `(pubkey, source, bias_type, bias_position, bias_size,
signature_count, normalized)`, so per-`pubkey` reads prune. **No `PARTITION BY`**: a
re-attacked key's `completed_at_ms` changes, so any time partition would scatter one
key's rows across partitions and they would never collapse — unpartitioned is the
correct choice for a full-scan batch ledger. `AggregatingMergeTree` (not
`SummingMergeTree`, which would silently `sum` every numeric non-key column,
including `completed_at_ms`/`outcome`) with per-column `SimpleAggregateFunction` pins
the exact combinator each column collapses under.

The offline readers all read this single ledger — the `bn experiment`
dedup (the ledger's attempted mask, every outcome), the per-source compute census,
and the coverage-confidence queries — all
`GROUP BY` the natural key. `bn purge` truncates this ledger alongside its Postgres
surfaces; both `bn experiment` and `bn purge` require `BN_CH_URL` (see [CLI](cli.md)).

## Analysis read-side — no Postgres tables

The read-side products (recomputed nonces, bias findings, correlation leads) are
**not** stored in Postgres. The live `bn.analysis_*` writeback tables and the
`bn.pending_analysis` doorbell queue were dropped by migration 0039. The
read side is now the on-demand [`analyze`](analysis.md) command, which reads the
recovered keys read-only and writes its own **SQLite** file (the dashboard reads that,
never Postgres). Postgres holds only the pipeline state plus the
`bn.key_break_class` recovery profile + `replay` provenance.

## Seeding attack params

`bn seed-attack-params --from <path>` loads tuned parameters into
`bn.attack_params` for the deprecated `tuned` scheduler mode. (Its producer
`tools tune` has been retired and the mode is slated for removal; config mode is
the production scheduler source.) `<path>` is a file, or a directory whose
`*.jsonl` are concatenated (sorted) and loaded as one batch — so the loader's
cross-file plateau-collapse and single transaction see every cell. The input is
**JSONL** (one cell per line) with enum fields as string names:

```jsonl
{"curve":"SECP256K1","algo":"ECDSA","bias_type":"zero","bias_position":"prefix","signature_count":4,"bias_size":132,"reduction":"flatter","reduction_params":{},"eliminate_alpha":true,"avg_time_seconds":0.0049,"normalized":false}
```

`reduction_params` is optional (defaults to `{}`); `avg_time_seconds` is ignored
(not a column — the loader drops it); every other field is required and
validated at load — an unknown enum name, a non-boolean `normalized`, or a
non-positive `bias_size`/`signature_count` fails the whole run. Every numeric
reducer key is optional and an absent key means "use the library default":
`flatter` accepts `{}` (default RHF 1.0219) or `{"rhf": <value>}`; `lll` accepts
`{}` (fplll defaults `LLL_DEF_DELTA = 0.99`, `LLL_DEF_ETA = 0.51`) or any subset
of `{"delta": …, "eta": …}`; `bkz` requires `{"block_size": …}` (fplll has no
default) plus any subset of `{"max_loops": …, "precision": …}` (defaults: BKZ
auto-abort and `FT_DEFAULT`). The loader is idempotent and runs in a single
transaction:

- **No active row for the cell** → insert (active).
- **Active row, identical content** → no-op.
- **Active row, different content** → insert a new active row, flip the old to
  `active=false`.

A tuner cell maps `bias_size → minimum signature_count`, with `count`
non-increasing in `bias_size`, so several rows share one `signature_count` (a
**plateau**). By default the active-row key omits `bias_size` and the loader
**collapses** each plateau to the smallest `bias_size` per cell key — the
breakover frontier (the smallest leak detectable with that many signatures) —
before upserting, so a plateau lands one useful row per count rather than
flip-flopping.

`--no-collapse` (default off) keeps every `(bias_size,
signature_count)` row — the full **dense grid**. The active-row identity then
additionally includes `bias_size`, so multiple biases at one `signature_count`
coexist as distinct active rows and only the exact `(count, bias_size)` point is
replaced on a re-seed. (The immutable upsert only flips rows it replaces, so purge
the cell before reseeding a regenerated grid whose breakovers shifted.)

`internal/seed/testdata/attack_params.example.jsonl` is a committed example spanning the full
attack-params taxonomy — every curve, both algos, every bias class, both
normalizations, a wide bias_size spread (real rows from the canonical bkz20
grid) — used by the `seed-attack-params` pixi task and the loader tests.
