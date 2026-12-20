# CLI — the `bn` binary

The Go I/O plane is a single binary, `bn`, with flat subcommands. Long-running
services and one-shot ops commands sit side by side; pick one at launch.

```bash
go build ./cmd/bn      # or: pixi run go-build
bn --help
```

## Subcommands

| Subcommand | Kind | Purpose |
|---|---|---|
| `bn api` | service | gRPC ingest API (`SubmitBatch` + `SubmitStream`). |
| `bn ingest-worker` | service | Consume `sig.ingest`: inline recovery (dup-`r`, k==d, k==h, small-nonce, and cross-key/cross-bundle reuse via the `(curve, r)` registry), persist to Postgres, enqueue HNP-feasible (per-source `≥2`-sig / advanced `@pooled`) axes into `bn.pending_schedule` (one transaction). |
| `bn schedule-dispatch` | service | Claim `bn.pending_schedule` axes, stream their windows, embed the N-oldest signature snapshot, and publish directly to `attack.scheduled` (the fleet feed, replaces the drain + outbox-relay). |
| `bn result-handler` | service | Consume `attack.result`; settle **every** attempt (SUCCESS/FAILURE/ERROR) to the ClickHouse `bn.attempts_ledger`, and on a recovery record the authoritative break to Postgres — the `bn.keys` transition + the `bn.key_break_class` HNP row — in one tx. |
| `bn reuse-solver` | service | Background Axis-A solver: periodically re-solve every reuse component with unrecovered keys — chiefly the oversized cyclic cores the inline drain's node cap skips — at a large budget, off the ingest hot path (read-only autocommit walk + connection-free solve + short apply, so it never pins xmin); first pass backfills the ~96k historically-skipped keys. |
| `bn maintenance` | service | Dedicated `VACUUM` loop that keeps the hot queue table (`bn.pending_schedule`) small, decoupled from autovacuum's shared workers (which the giant partitions' anti-wraparound freezes monopolize). Single instance; `--vacuum-interval` / `BN_MAINTENANCE_VACUUM_INTERVAL` cadence (default `5s`). |
| `bn migrate` | one-shot | Apply / roll back embedded PostgreSQL migrations (`up`/`down`/`status`). |
| `bn migrate-ch` | one-shot | Apply / roll back embedded ClickHouse migrations (`up`/`down`/`status`) for the attempts ledger. |
| `bn ensure-broker-policy` | one-shot | Materialize the RabbitMQ policies the pipeline depends on — the `attack.scheduled` reject-publish RAM cap and the `sig.ingest` reject-publish disk-safety cap (50 GiB) — via the management API (idempotent upsert). Runs as the `bn-rabbitmq-init` service, gating `bn-schedule-dispatch`; derives its endpoint + credentials from `BN_AMQP_URL`. |
| `bn seed-attack-params` | one-shot | Import tuned `attack_params` JSONL into PG for `tuned`-mode scheduling (`--from` a file, or a directory whose `*.jsonl` are concatenated). Default collapses each plateau to the breakover frontier. |
| `bn seed-sources` | one-shot | Register extractor sources from a JSON array into `bn.sources` (`--from FILE`; idempotent, per-element). |
| `bn register-source` | one-shot | Register a single extractor source in `bn.sources` (idempotent; errors on `normalized` conflict). |
| `bn params {list,deactivate,activate}` | one-shot | Toggle / inspect `bn.attack_params` rows by filter (`--curve/--algo/--type/--position/--offset/--bias/--count/--reduction/--normalized/--eliminate-alpha`, or a trailing id). `deactivate`/`activate` need a filter or `--all`; `--dry-run` previews. `activate` reactivates the newest row per cell and refuses an active-set collision unless `--supersede`. See [runbook](runbook.md#toggling-attack_params-bn-params). |
| `bn backfill` | one-shot | Replay legacy msgpack data through the ingest API exactly like a live extractor — persists + recovers, and enqueues scheduling axes into `bn.pending_schedule` for the dispatcher, gated by the per-source targeting gate (default-off). |
| `bn schedule` | one-shot | Schedule HNP attacks on an already-ingested (bulk-backfilled) population: per key, direct-publish the currently-feasible cells to `attack.scheduled`, windowed exactly as the live path would under each target's `window_mode` (`bn.attack_targeting`; the faithful retroactive twin), bundled into one shared-pool job per `(key, source)` via the same joint chunker the live feed uses (C→1 dedup). Resumable (per-page cursor flush), rate-limitable; a completed re-run is a loud no-op unless `--reset`. **`--class bias_type-position` (comma list) is REQUIRED** and names exactly the classes this run schedules — there is no all-classes default, so an unnamed class (e.g. `common-offset`) is never scheduled and a `--window-mode` override cannot over-tile it. `--window-mode` overrides the traversal for this run only (without mutating targeting) — the one-time `tilehalf` half-offset backfill that keeps the live policy at `tile2`. |
| `bn experiment {run,status,list}` | one-shot | Imperative attack dispatch: fire operator-named cells against an ingested population and read back per-cell results ([Experiments](experiment.md)). |
| `bn target {enable,disable,list}` | one-shot | Control per-source attack targeting — which `(bias_type, position)` classes a source may auto-attack, and each class's `--window-mode`. Targeting is off until enabled. |
| `bn scan` | one-shot | Stream a legacy msgpack file into a per-pubkey signature-count histogram for the backfill core-hour estimator. Always counts distinct `(r, msg_hash)` per pubkey — the honest watermark delta. |
| `bn scan-db` | one-shot | Build the same estimator histogram(s) directly from `bn.keys.signature_count` (the deduped watermark) instead of a msgpack — `--all --out-dir` emits every `(source,curve,algo)` triple from one scan, or `--source/--curve/--algo` for one. Excludes `@pooled` and `signature_count=0`; `--active-only` restricts to still-ACTIVE keys. Full-scans `bn.keys`, so run with ingest quiescent. |
| `bn feasible-dump` | one-shot | Emit the production `Feasible` cell-sets as the committed golden fixture (SHA-256 per case) that pins the Rust + Python `Feasible` mirrors to the Go scheduler. |
| `bn verify-pipeline` | one-shot | Drive a verification corpus through the live controller stack: submit every `VerifyCase` to `bn api`, then poll `bn.keys` per case until it reaches its expected terminal state ([verify-pipeline](verify-pipeline.md)). |
| `bn purge` | one-shot | Inspect (dry-run) or, with `--apply`, clear every `bn.*` table and drain the pipeline queues; `--only`/`--except` scope the surfaces. The pre-production cleanup step between `verify-pipeline` and the production flip ([purge](purge.md)). |
| `bn registry-prune-owners` | one-shot | Delete one curve's stale first-sighting OWNER points from the embedded `(curve, r)` nonce registry — the registry half of retiring a curve-exclusive source (its `bn.signatures` gone, so the owner points would fabricate phantom collisions on a re-ingest). Deletes only OWNER points (`tagOwner`); any small-nonce points an already-seeded store still carries are left intact. `--curve C`, dry-run unless `--apply`; requires the ingest worker stopped (registry exclusive lock), like `bn purge`. |
| `bn build-small-nonce-bloom` | one-shot | Build + persist the resident small-nonce Bloom filters: one `<curve>.bloom` per non-brainpool curve into `--dir` (default `data/small-nonce-bloom`), built OFFLINE so the multi-hour 2³² walk never blocks the ingest boot path. The ingest worker only loads them and refuses to ingest a Bloom-capable curve whose filter is absent. `--curves`/`--max-bits`/`--fp`; an SSD/RAM tier, never the HDD pool. |
| `bn build-skip-set` | one-shot | Build the EXACT set of already-ingested signature identities (`SHA-256(Q‖r‖msg_hash)[:16]`, sorted, mmap-searched — never a Bloom) the full-chain bitcoin extractor consumes via `--skip-set` to DROP already-stored signatures before bn-api, so a 0→tip re-scan (single-sig backfill) stops re-paying a per-bundle ingest dedup no-op on the ~2.24e9 corpus sigs. Reads the already-backfilled corpus msgpack(s); malformed legacy records are counted+skipped, a non-empty corpus yielding zero valid signatures fails loud. Holds ~36 GB in RAM at corpus scale — write `--out` to an SSD tier, never the HDD pool. `--from` (comma-list/repeat), `--curve` (flag or filename token), `--out`. |
| `bn small-nonce backfill` | one-shot | Give at-ingest small-nonce detection **retroactive** coverage over signatures stored before the filters existed: stream each `bn.signatures` hash partition concurrently (a plain Seq Scan — there is no `r`-index), probe the resident Bloom filters, confirm the ~1e-6 hits via inline BSGS, and record the class-5 breaks outside any ingest transaction. Requires the filters built first (`bn build-small-nonce-bloom`); resumable at partition granularity and idempotent. `--dir`/`--state-dir`/`--max-bits`/`--concurrency`/`--fp`. |
| `bn small-privatekey backfill` | one-shot | Give at-ingest **small-private-key** detection **retroactive** coverage over pubkeys stored before it existed: a public key whose private key is small (`min(d, order−d) < 2³²`) lands in the SAME small-nonce Bloom filter as `x(d·G)`/`encode(d·B)`, so this streams the `bn.pubkeys` heap by **ctid block-range** concurrently (PG18 Tid Range Scan — **no `bn.signatures` scan**, the cheapest backfill in the tree), probes each pubkey's own curve against the resident filters, confirms the ~1e-6 hits via BSGS, and records the class-9 break (per real source, excluding the `@pooled` sentinel) outside any ingest transaction. Reuses the small-nonce filters (`bn build-small-nonce-bloom`) — no separate filter. Fail-loud coverage gate (a present Bloom-capable curve with no filter aborts before scanning); idempotent (first-write-wins + `ON CONFLICT DO NOTHING`), so an interruption is recovered by re-running from scratch. Pool bounded to `2*concurrency+2` so the heap read never starves live ingest. `--pg-url`/`--dir`/`--max-bits`/`--concurrency` (HDD/ZFS-safe ~4-6)/`--fp`/`--fp-high-factor`. |
| `bn backfill-trivial` | one-shot | Give the at-ingest single-signature **trivial** degenerate-nonce checks (k==d, k==qx, k==qy) **retroactive** coverage over every already-ingested key, including already-broken ones. **Phase 1** builds ONE in-RAM target Bloom via a reader→compute→writer pipeline: a handful of reader connections (`--pubkey-read-concurrency`) stream `bn.pubkeys`, `#cores` compute workers (`--pubkey-concurrency`) derive each key's per-check target(s) (the base-mults), and a single writer Add()s them — so resident RAM is one filter regardless of concurrency and the CPU work scales with cores, not DB connections. The Bloom is sized from `pg_class.reltuples` (or `--expected-keys`) with a fail-loud undersize guard. **Phase 2** Seq-Scans the `bn.signatures` hash partitions concurrently (`--concurrency`, HDD-matched ~4-6), probes the Bloom per row, and on the ~1e-6 hits resolves the key and records each verify-gated break outside any ingest tx. Idempotent (no duplicate `bn.key_break_class` rows; accumulates classes on already-broken keys); resumable at partition granularity when `--state-dir` is set. Cross-key reuse is out of scope (the reuse worker owns it). `--include-small-nonce` folds the small-nonce backfill into the SAME scan — probing the resident filters per row and recording class-5 breaks, so one pass covers both instead of a separate `bn small-nonce backfill` (`--small-nonce-dir`/`--small-nonce-max-bits`/`--small-nonce-fp`; requires the filters built). `--include-k-equals-h` adds the per-signature k==h check (nonce == message digest; ECDSA/Schnorr — EdDSA k==h is un-backfillable) in the same scan — **expensive**: k==h has no precomputable Bloom target, so it is a base-multiply on every row, fanned to the `--pubkey-concurrency` CPU pool (decoupled from the HDD scan). `--pg-url`/`--concurrency`/`--pubkey-concurrency`/`--pubkey-read-concurrency`/`--fp`/`--sizing-headroom`/`--expected-keys`/`--state-dir`/`--include-small-nonce`/`--include-k-equals-h`. |
| `bn source-stats reconcile` | one-shot | Rebuild the `bn.source_stats` per-source volume rollup from `bn.keys` (the lab-screen dashboard's read model). Run once after migrating to seed the pre-existing backlog, and to repair drift; full-scans `bn.keys`, so run with the ingest worker stopped. |
| `bn detect-reuse status` | one-shot | Report global nonce-reuse recovery state read-only: the reuse ledger tallies (findings split intra-key / cross-key / mixed, plus recoveries) and the pending-recovery queue depth. Detection is an at-ingest `(curve, r)` registry invariant and recovery is event-driven in `bn ingest-worker`, so there is no backfill to run. |
| `bn backfill-dispatch-cursor` | one-shot | Reconcile `bn.keys.dispatched_through_seq` (the migration-0034 keyset cursor, default `0`) to the `ingest_seq` at each already-scheduled axis's ordinal watermark — the dispatch cutover. Run **once, pipeline paused, before deploying `schedule-dispatch`** (which fails loud on a remaining inconsistency); paged by `--batch` key_id range, idempotent. |
| `bn ae-detect` | one-shot | Artifact evaluation (E2): validate an E2 dataset at the production API and queue boundaries and run the ingest-time recoveries (single-signature checks, Bloom + BSGS small-nonce, the reuse solver) offline. |
| `bn health-probe` | one-shot | Probe a `bn` gRPC server's `grpc.health.v1` endpoint (the container healthcheck). |

The read-side analysis surface is **not** a `bn` subcommand: it is the Python
`analyze` build (`pixi run analyze` → dashboard-owned SQLite) and the loopback-only
Flask `dashboard` (`pixi run dashboard`), plus the on-demand `report-funds` report —
all under `analysis/` in the `analysis-writeback` pixi env
(see
[Read-side analysis](analysis.md) and [the dashboard](dashboard.md)). The old
`bn dashboard` Go service was retired with the live writeback path.

### `bn result-handler`

`bn result-handler` resolves `--pg-url`/`BN_PG_URL`, `--ch-url`/`BN_CH_URL`
(required — fail-loud,
with a startup ping), and `--amqp-url`/`BN_AMQP_URL` (no guessed defaults). It
consumes `attack.result`, validates each `AttackJobResult` at the queue boundary
(rejecting malformed messages without requeue), and **settles every attempt —
SUCCESS, FAILURE, ERROR — to the ClickHouse `bn.attempts_ledger`**:
the ledger is the
single complete per-attempt store. **On a recovery it also records the
authoritative break to Postgres** in one transaction — transition `bn.keys.status`
to `BROKEN`, store the recovered key, and record the HNP recovery's `class` +
`replay` provenance blob (the winning reduced signature set + per-nonce orientation
+ bias/reduction params) in `bn.key_break_class`.
The
common no-recovery settle opens **no Postgres transaction at all** — CH-insert-only.
A broken key schedules nothing further — the dispatcher skips its non-ACTIVE axis,
so no pending work is cancelled. Validation stays strict, but a
dropped inner result that carried a SUCCESS is made **loud**: the handler fires the
alert-level `bn_recovery_dropped_total{reason}` and logs the entire marshaled
message plus the recovered key, so a worker↔handler skew can never drop a genuine
break quietly. A `transient` ClickHouse write error pauses consumption and retries
with bounded backoff; a `structural` one (or an exhausted retry) fails the handler
loud (it exits for the supervisor to restart). The active-status guard makes a
re-delivered SUCCESS idempotent — it never overwrites an earlier recovered key (see
[Database](database.md) for the ledger's natural key and the Postgres break tables).
It settles deliveries in **batches** — up to `--result-batch-size`
(`BN_RESULT_BATCH_SIZE`, default `512`) results in one Postgres transaction (one
WAL fsync per batch), flushing a partial batch after `--result-batch-timeout`
(`BN_RESULT_BATCH_TIMEOUT`, default `100ms`); the AMQP prefetch equals the batch
size.
Runs 1–3 instances; shuts down gracefully on SIGINT/SIGTERM.

### `bn schedule-dispatch`

`bn schedule-dispatch` is the standalone fleet feed:
it resolves `--pg-url`/`BN_PG_URL`, `--amqp-url`/`BN_AMQP_URL`, and the scheduler
mode `--attack-params-source`/`BN_ATTACK_PARAMS_SOURCE` (+ `--attack-params-config`
in `config` mode) — the same feasibility inputs the ingest worker's inline
scheduler once read (no guessed defaults). Per sweep it lease-claims K axes from
`bn.pending_schedule` (sharded `key_id % 64` `FOR UPDATE SKIP LOCKED`, the lease is
`claimed_at`/`claim_id`; migration 0034), streams each axis's windows in bounded
keyset batches off `bn.keys.dispatched_through_seq` (migration 0035), **embeds the
N-oldest / windowed signature snapshot** (the worker is fetchless), and publishes each batch directly to `attack.scheduled`,
then advances the dual cursor MONOTONICALLY — banked even if the lease rotates
mid-publish, with delete/release still lease-guarded. It is horizontally
scaled — `BN_SCHEDULE_DISPATCH_REPLICAS` (default `4`) replicas ×
`--concurrency`/`BN_SCHEDULE_CONCURRENCY` (default `4`) work-stealing sweep
goroutines, each on its own AMQP connection — so N replicas run safely against the
sharded claim. Tunables: `--claim-batch`/`BN_SCHEDULE_CLAIM_BATCH` (axes per claim,
default `64`), `--band-size`/`BN_SCHEDULE_BATCH` (ordinals per window batch, default
`1000`), `--lease`/`BN_SCHEDULE_LEASE` (claim lease, default `30s` — a rotated lease
no longer loses published progress now the advance is monotonic, but a lease shorter
than the worst-case visit lets a peer re-claim and re-publish duplicate windows, so
keep it above the worst-case claim→advance latency), `--cap-gate-msgs`/`BN_SCHEDULE_CAP_GATE_MSGS` (the capacity-gate
margin, default `2000`; see below), and `--publish-confirm`/`BN_SCHEDULE_PUBLISH_CONFIRM`
(default `true`; the race backstop, see below). Shuts down gracefully on SIGINT/SIGTERM.

**Backpressure is a producer-side capacity gate.** Before a round reads its
signatures, the dispatcher reserves an `attack.scheduled` feed shard only while that
shard's ready backlog is at or below `--cap-gate-msgs` (default `2000`, well under
the 8 GiB / N-shard
reject-publish cap). A saturated feed short-circuits the round to backpressure —
with **no signature read** — leaving the cursor **un-advanced** so nothing is lost
or double-counted; the reserve is shard-local, so one lagging shard never stalls the
feed to the others, and only genuine global saturation (all shards full) pauses the
sweep. This holds in BOTH publish modes: with `--publish-confirm=true` (default) the
broker's reject-publish nack is the extra shard-filled-during-build backstop, with
`--publish-confirm=false` the gate is the sole backpressure. There is no
`bn.attack_outbox` and no outbox-depth valve — the fleet's consume rate paces the
feed directly.

### `bn api` and `bn ingest-worker`

`bn api` and `bn ingest-worker` resolve each connection from a flag or its env
var (no guessed defaults): `--pg-url`/`BN_PG_URL`, `--amqp-url`/`BN_AMQP_URL`.
`bn api` also takes `--grpc-addr`
(default `:50051`); both take `--sources-refresh-interval` (default `30s`) for
the `bn.sources` cache. Both shut down gracefully on SIGINT/SIGTERM.

`bn ingest-worker` additionally requires the attack-params mode
`--attack-params-source`/`BN_ATTACK_PARAMS_SOURCE` (`config` | `tuned` | `off`, no
guessed default).
`config` evaluates the overhead-law formula directly in the scheduler from
`--attack-params-config`/`BN_ATTACK_PARAMS_CONFIG` (the
`config/attack-params.json` file; required in this mode); `tuned` reads
the seeded `bn.attack_params` frontier instead (required non-empty in this
mode); `off` disables auto-scheduling entirely — the worker persists signatures,
advances counts/watermarks, and runs nonce-reuse recovery, but schedules no attack
jobs (needs neither the config file nor seeded rows), so you can run `bn experiment`
without the fleet auto-attacking. The three are mutually exclusive —
never a silent fallback between them.

`bn ingest-worker` consumes `sig.ingest` across an **in-process pool** sized by
`--ingest-concurrency`/`BN_INGEST_CONCURRENCY` (default `32`, must be ≥ 1). Each
bundle routes to a slot by `fnv1a(pubkey) % N`, so a key's bundles stay strictly
serial (preserving the dup-`r` probe / `ApplyIngest` ordering, which
assume no two concurrent same-key bundles) while distinct keys run in parallel —
the headline backfill throughput win. Scaling is by **goroutines in one
process, never multiple worker processes**: the `ingest_seq` ordinal is a
per-process atomic, so replicas would emit overlapping ordinals. The single
Postgres pool serves the whole ingest transaction (get-or-create `key_id`,
dup-`r` probe, conflict-aware insert, delta count), held only briefly
per bundle. The AMQP prefetch is derived as N × 8 (concurrency × the per-slot
fair-share), split evenly across the `sig.ingest` shard consumers — the **aggregate** in-flight bound, not a per-slot cap:
the dispatcher hands off without blocking, so a hot slot's FIFO can transiently
exceed 8 while the aggregate stays within prefetch), so the broker never pushes
more unacked deliveries than the pool can hold — worst-case buffered memory is
prefetch × a full bundle (capped at 64 MiB). On SIGINT/SIGTERM the dispatcher
stops, each slot drains its FIFO, and in-flight/queued bundles fail their
cancelled DB calls and redeliver (no loss).

`BN_INGEST_ONESHOT` (env-only; **default on**; a non-boolean value fails loud)
serves the dominant **all-new single-signature bundle** — a brand-new pubkey's lone
genuinely-new signature, the bitcoin single-sig backfill workload — from **one
autocommit CTE** instead of the ~8-round-trip transaction (signature insert +
per-source key upsert folded together; ~2.7× throughput measured, the gain scaling
with per-round-trip PG latency). The gate is fail-closed: any bundle
that is not provably that simple case (a repeat pubkey, a multi-sig bundle, a
recovery, a nonce collision, or a small-nonce hit) falls back to the unchanged
transaction, so the unqualifying path is byte-for-byte the slow path. Set
`BN_INGEST_ONESHOT=false` and recreate `bn-ingest-worker` to roll back to the
untouched transaction — the emergency off-switch; the boot log prints whether the
fast path is enabled or disabled.

`bn ingest-worker` no longer schedules inline: `ApplyIngest` only **enqueues** each
dirty `(key_id, source)` axis into `bn.pending_schedule`,
in the same transaction as the signature insert (a deduped `ON CONFLICT DO NOTHING`
— one pending row per axis per burst, no per-bundle write-amplification). It fires **no**
in-tx `NOTIFY` (that took a database-wide `PreCommit_Notify` lock serializing every ingest
commit); the ingest worker Signals a debounced `ScheduleNotifier` **after** the commit,
coalescing the dispatcher wake to one `NOTIFY schedule` per ~100 ms. The
standalone `bn schedule-dispatch` service (above) drains that queue into
`attack.scheduled`; **it, not the ingest worker, is the fleet's feed rate** — scale
it via `BN_SCHEDULE_DISPATCH_REPLICAS` × `BN_SCHEDULE_CONCURRENCY`, never cap it to
protect Postgres while the fleet is unsaturated (scale Postgres instead).

The windowed job fan-out is paced by the dispatcher's producer-side capacity gate
(above), and the ingest worker's deduped `bn.pending_schedule` enqueue carries no
per-window write-amplification to bound. The lever that *reduces* the windowed fan-out at the
source is the per-target **window mode** (`bn target enable --window-mode
none|step|tile|slide|tile2|tilehalf`): it thins or widens the
windows the dispatcher emits per key/cell (step every S-th, tile disjoint, none
oldest-N only), so a thinned mode shrinks the job volume rather than merely pacing
it. slide stays complete trailing coverage; tile2 is ~2× tile (the base plus the
half-offset tiling, to catch border-straddling biases) and tilehalf is the
half-offset tiling alone.

Every windowed-job publisher shares two **per-job window caps** that split windows into
bounded jobs so no single windowed job pins one worker core for minutes-to-hours or overflows
the AMQP message limit: `BN_LIVE_SLIDE_JOB_TARGET_MS` (default `600000`) is the per-job
reduction wall-time budget — for a shared-pool job (`bn schedule-dispatch` AND `bn schedule`, which
both bundle a key's cells through `jointChunkWindows`) the **summed** compute across its
bundled cells; `bn experiment` stays single-cell via `chunkLiveSlideWindows`
— and `BN_LIVE_SLIDE_MAX_EMBEDDED_SIGS` (default `600000`)
caps the signatures a job embeds in its union span (≈ 60 MB on 256-bit curves, ≈ 126 MB on the
rare P-521 — keep under RabbitMQ's 128 MiB `max_message_size`). The caps bound every windowed
job — the live `bn schedule-dispatch` feed, `bn schedule`, and `bn experiment`. Both are
env-only (no flag), read once at startup by `bn schedule-dispatch`, `bn schedule`, and
`bn experiment` (rejected loud if non-integer or `< 1`); each inherits the overrides via the
compose `&bn-env` anchor.

The Rust attack worker is a **separate** binary (`attack-worker`, built from the
`worker` crate in `rust/`) — it scales horizontally to ~1000 instances and links
libflatter/libfplll via FFI, so it is not a subcommand of `bn`. Its sole
subcommand `attack-worker run` is the consume loop — it consumes
`attack.scheduled`, reads the resolved `AttackParam` and the N oldest signatures
per job from the dispatcher-embedded `AttackJob` (it is **fully fetchless** — it never
connects to PostgreSQL at all: params and
signatures ride the message), runs
the bundled attempts, and publishes the bundled
`AttackJobResult` to `attack.result`. `run` flags/env: `--amqp-url`/`BN_AMQP_URL`
(no `--pg-url` — there is no PG connection of any kind),
`--transient-backoff-ms` (default `1000`, the wait before
requeueing after a transient infrastructure failure),
`--dispatch-timeout-ms`/`BN_DISPATCH_TIMEOUT_MS` (default `14400000` = 4h, the
per-job deadline — if a reduction has not finished within it the worker publishes
an attributed `OUTCOME_ERROR` result, acks the delivery, then **exits the
process** so the supervisor restarts it; the `spawn_blocking` FFI reduction
cannot be cancelled, so process restart is the only way to reclaim the orphaned
thread. The 4h default is a ceiling above any healthy job — one job bundles every
threshold crossed in an ingest, so a backfill of a heavily-reused key runs
thousands of reductions sequentially. Keep it below the broker's
`consumer_timeout`),
`--startup-jitter-ms`/`BN_STARTUP_JITTER_MS` (default `3000`, a deterministic
per-instance startup delay derived from `HOSTNAME` so a fleet restarting
together does not stampede the broker — kept small because it runs before the
`/metrics` listener binds, so a larger value makes freshly-restarted workers
count as dead; `0` disables), and
`--metrics-addr`/`BN_METRICS_ADDR`, and `--prefetch`/`BN_PREFETCH` (default `2`,
the AMQP per-consumer prefetch). The worker owns ONE feed shard
(partition-by-worker), so
this is the whole in-flight buffer for the process — no per-shard split. At `1` the
worker holds only the job it is reducing and, after acking, waits an ack→deliver
round-trip for the next — idle time that, across a large consumer fleet, starves
broker delivery below what the fleet could process. At `2` the broker pre-buffers
the next job locally so the **strictly-sequential** dispatch (one reduction at a
time — this is a pipelining buffer, **not** concurrency) starts the next without
that round-trip. `0` is rejected (AMQP treats it as *unlimited*). Its safe range is
coupled to the `consumer_timeout` / `--dispatch-timeout-ms` margin, which is sized
for `1`: at `>1` a job buffered behind a multi-hour reduction can trip
`consumer_timeout` first and be requeued (no loss, wasted recompute), so raise
`consumer_timeout` too if you tune prefetch up for large-batch workloads. Keep it
small (2–3) — a large value hoards jobs the worker's shard-siblings could drain.
The
reduction runs on a blocking thread so a minutes-long solve
never starves the AMQP heartbeat. On `SIGTERM`/`SIGINT` the worker stops
consuming and exits cleanly; an in-flight job is redelivered.

The non-fleet, offline one-shots live in a second binary, `tools` (the `tools`
crate in `rust/`), so the ~1000-instance worker image carries none of them:
`tools calibrate` derives the overhead model's `bias_loss` constant per cell,
feeding `config/attack-params.json` (the formula is evaluated
in the Go scheduler),
`tools verify-corpus-gen` synthesises the pipeline-verification corpus, and
`tools measure-backfill-timing` measures the committed per-cell reduction timing
the backfill core-hour estimator consumes.

### `tools calibrate`

```bash
tools calibrate --algo ECDSA --curve SECP256K1 --bias-class zero-prefix \
  --min-bias 6 --reduction bkz --block-size 20 --no-normalized --out /tmp/loss.jsonl
```

Derives each `(curve, algo, bias class, normalized)` **cell**'s overhead-law
`bias_loss` constant for the
config-mode scheduler config (`config/attack-params.json`). It
**replaces** the former `tools tune` (a full `bias_size` sweep) plus `tools
fit-losses` (a weighted-SSE fit) with one explainable per-cell measurement.

At the cell's smallest (hardest) bias `--min-bias` it runs the **production
attack** (`build_*_hnp → reduction → solve`, the same path the worker uses) on
planted-key bundles, finds the smallest signature count `C` that recovers **100%**
of `--trials` of them, and inverts the count formula so it reproduces `C` at that
bias:

```text
count = ceil(nbits / (bias_size − bias_loss))   [+1 for a common bias]
  ⇒    bias_loss = min_bias − nbits / C_eff
       C_eff = C  (zero)  |  C − 1  (common, undoing the +1 differenced sample)
```

Only `bias_loss` is calibrated. The fit is **exact at the recovery wall** and
**conservative for easier biases**. Cells run **sequentially in one process** (fplll is not
thread-safe) — there is no `--jobs` flag; parallelise by slicing across
invocations by curve / bias-class. A cell whose `--min-bias` does not reach 100%
recovery within the curve's `nbits` budget, or whose inverted loss lands outside
`[0, min_bias)`, is reported as a per-cell error and the run exits non-zero after
calibrating the rest (fail-loud — raise that cell's `--min-bias` and rerun).

One JSONL record per calibrated cell (the same shape `fit-losses` emitted, with
`points = 1`) is written to `--out` or stdout; `bias_offset` appears only for
interior (offset) cells:

```jsonl
{"curve":"SECP256K1","algo":"ECDSA","bias_type":"zero","bias_position":"prefix","normalized":false,"bias_loss":1.333,"points":1}
```

`nbits` is resolved from the shared `curve_ops::Curve` parameters (the workspace's
one string⇄curve table), so calibration cannot drift from the production curve
definitions; an unknown curve fails loud. Fill the per-(curve, algo, class)
`config/attack-params.json` from this **per-cell JSONL** — one
cell per line into the matching `end.<class>` / `offset.{zero,common}` cell.
Alongside the JSONL, a **per-class conservative summary** — the **max** `bias_loss`
per `(curve, {end-raw, end-normalized, offset})` bucket — is printed to
**stderr**; under the per-class config it is a conservative per-bucket *lower
bound* (use it as a sanity floor, fill from the JSONL). See
[the calibrator reference](calibrate.md) for the full flag surface, the
wall/conservative property, and the deprecated tuned-mode note.

### `tools measure-backfill-timing`

```bash
OPENBLAS_NUM_THREADS=1 OMP_NUM_THREADS=1 \
  tools measure-backfill-timing \
    --curve SECP256K1 --algo ECDSA --reduction bkz --block-size 20 \
    --config config/attack-params.json --reps 5 \
    --jobs 160 \
    --out data/backfill-timing/SECP256K1_ECDSA_bkz.json
```

`--curve`/`--algo` accept the Weierstrass ECDSA/Schnorr curves **and** EdDSA
(`--curve EDWARDS25519 --algo EDDSA`, or `EDWARDS448`) — the EdDSA arm times the
worker's `solve_eddsa_attempt` on an unbiased instance, the same as the ECDSA/Schnorr
path.

Measures the committed timing table the backfill core-hour estimator consumes.
For one
`(curve, algo, reduction)` it times, for every collapsed-frontier cell a backfill
schedules (the union of `Feasible(0,N)`), the **full** per-attempt time-to-fail
on an unbiased instance — by driving the worker's own `solve_*_attempt`, so
build → reduce → decode → predicate (and the reconcile brute-force) are folded in
and cannot drift from the fleet — plus the per-job snapshot-decode overhead by
snapshot size. It is a manual operator artifact, **not** part of `pixi run all`
(only its fast unit/golden tests ride the gate). The cell-enumeration mirror is
pinned to the Go scheduler by a golden-parity test against `bn feasible-dump`'s
fixture.

**Parallel + resumable**. `--jobs N` fans the cell set across up to
`N` child processes (process-level — fplll is not thread-safe); `--shards`
sets the round-robin partition / resume granularity (default 1024, decoupled from
`--jobs`). Each shard streams measured cells to `<out>.ckpt/shard-NNN.jsonl` as they
complete, so a crash or kill loses at most the in-flight cells and **re-running the
exact same command resumes** (delete `<out>.ckpt/` to restart; a `manifest.json`
mismatch aborts a resume that would mix incompatible inputs). On completion it
validates every cell + overhead size is present (fail loud, no interpolation),
writes `--out` atomically, and removes the checkpoint dir.

`--jobs 1` (single process) is the **intrinsic, uncontended floor** — run it on an
idle box, fleet down, `OPENBLAS_NUM_THREADS=1`. `--jobs > 1` is a **contended
measurement** (concurrent reductions share memory bandwidth): faster to produce and
a realistic lower bound at that per-box density, but **not** the intrinsic floor.
The table records which via `provenance.measured_on`
(`idle-fleet-down-min-of-reps` vs `parallel-contended-min-of-reps`) and
`provenance.jobs`; the estimator accepts both and reframes its headline + caveat.

`--cells <misslist.json>` measures ONLY the cells + overhead sizes in
the JSON miss-list (the estimator's per-cell cache fill) instead of the full
collapsed frontier — each coordinate validated for membership in the config's
measurement set. Usually the one-command estimator drives this; see below.

### Backfill estimator (`pixi run estimate`)

The one-command estimator: given `--config` (+ repeatable `--set
dotted.path=value`) and `--from <msgpack>`, it scans (this `bn scan`), measures only
its per-cell cache misses (`tools measure-backfill-timing --cells`), and renders the
fleet core-hour estimate — caching the histogram and every measured cell under
`.estimator_cache/` so repeat runs (e.g. an offset-density sweep) are near-free.
Run it as `pixi run estimate …` (a default-env task that sets `PYTHONPATH` and the
single-thread `OPENBLAS_NUM_THREADS`/`OMP_NUM_THREADS` caps the measure phase needs,
and forwards your args — no env vars to remember).
`--jobs 1` → intrinsic floor, `--jobs N` → contended. `--histogram`/`--timing` bypass
the cache; `bn`/`tools` are built incrementally on demand (a no-op when current, so a
prebuilt can't go stale) unless overridden by `--bn-bin`/`--tools-bin` or
`$BN_BIN`/`$BN_TOOLS_BIN`. The secondary controller-plane bottleneck check is opt-in: give all of
`--ingest-rate`/`--relay-rate`/`--result-rate` (measured throughputs) to render it, or
none to skip it — a partial set fails loud. `--latex` renders the same estimate as
booktabs `tabular` fragments (summary, by-class, heaviest buckets, controller plane;
LaTeX-special chars escaped, caveats as `%` comments) you `\input` into the paper,
instead of the plain-text report. See
[scripts/backfill_estimate/README.md](../../scripts/backfill_estimate/README.md).

### Metrics flag (all services)

Every long-running service (`bn api`, `bn ingest-worker`, `bn schedule-dispatch`,
`bn result-handler`, `bn reuse-solver`, `bn maintenance`, `attack-worker run`) takes `--metrics-addr` /
`BN_METRICS_ADDR` (e.g. `0.0.0.0:9100`). Empty / unset means no `/metrics`
listener is started — explicit, per the strict-correctness "no guessed
defaults" policy. See [Observability](observability.md) for the metric
inventory and label discipline.

### `bn backfill`

```bash
bn backfill --from <FILE> --source <NAME> [--curve <CURVE>] [--algo <ECDSA|SCHNORR|EDDSA>] \
            [--api-addr <HOST:PORT>] [--skip <N>] [--rate <BUNDLES_PER_SEC>] [--publish-streams <N>] \
            [--max-queue-depth <N> --amqp-url <URL> \
             --resume-queue-depth <N> --queue-poll-interval <DUR>]
```

Replays one pre-rewrite msgpack file through the running `bn api`'s
`SubmitStream`. `--from` and `--source` are required. `--curve` and `--algo`
(both case-insensitive — any [supported curve](constants.md) and `ecdsa` |
`schnorr` | `eddsa`) come from the explicit flag **or** a recognized, fail-loud
token in `--from`'s base name (canonical/NIST curve spellings plus the RFC 8032
`ed25519`/`ed448` aliases, and the algo names) — no fuzzy guess: an
absent/ambiguous token errors, and a flag that disagrees with the filename
errors (the flag wins, but a mislabeled file can't silently ingest under the
wrong curve). `--api-addr` resolves from
`BN_API_ADDR` when omitted (the `bn-migrate` container sets it to
`bn-api:50051`), failing loud if both are unset. `--skip N` advances past the
first `N` records to resume an interrupted run. `--rate R` caps submissions at `R`
bundles/second (`0` = unlimited) — the operator relief valve for running a
backfill alongside an active fleet without starving the result-handler on
the shared Postgres WAL. `--max-queue-depth D` adds *adaptive* backpressure:
it pauses the replay whenever the `sig.ingest` ready backlog floods past `D`
and auto-resumes once it drains to `--resume-queue-depth` (default `D/2`), so
the queue can't balloon into the millions when the ingest worker falls behind
— it needs `--amqp-url`/`BN_AMQP_URL`, probes every `--queue-poll-interval`
(default `2s`), and composes with `--rate`. Validator rejects are
skipped-and-counted (not fatal); msgpack decode failures abort the run.
The `submission_id` per request is derived deterministically from
`(file_path, record_offset)`, so re-runs are safe — see
[Backfill](backfill.md) for the operator procedure.

`bn backfill` submits exactly like a live extractor: the ingest worker persists,
dedups, and runs inline recovery (dup-nonce / k==d / small-nonce / reuse), and
enqueues its dirty scheduling axes into `bn.pending_schedule` for the
`bn schedule-dispatch` worker, which applies the per-source targeting gate (default-off). A backfill into a source whose bias classes are disabled schedules
nothing — the dispatcher's targeting gate publishes no jobs for it. Because targeting
is forward-only, schedule any pre-enable backlog afterwards with `bn schedule`.

### `bn schedule`

```bash
bn schedule --curve <CURVE> --algo <ECDSA|SCHNORR|EDDSA> --source <NAME|@pooled> \
            --attack-params-config <FILE> \
            --class <TYPE-POSITION>[,...] [--window-mode <MODE>] \
            [--rate <JOBS_PER_SEC>] [--concurrency|-j <N>] [--limit <N>] [--pubkey <HEX> ...] \
            [--dry-run] [--reset] [--amqp-url <URL>] [--pg-url <URL>]
```

Schedules HNP attacks on an already-ingested (bulk-backfilled) population for one
`(curve, algo, source)` axis — the **faithful retroactive twin of live
autoscheduling**. It walks
the ACTIVE, targeting-enabled keys oldest-first (ascending `key_id`) and, per key,
computes the currently-feasible cells the auto-scheduler would have emitted — the
collapsed breakover frontier from `--attack-params-config` (config mode), filtered
by the per-source targeting gate (`bn target`) — and **reads each cell's
`window_mode`** from `bn.attack_targeting` to emit the **same windows** the live
path applies going forward (`none` oldest-N single window, `step`/`tile` uniformly
thinned, `slide` complete). It **direct-publishes** the (chunked)
`AttackJob`s straight to `attack.scheduled`. Results
settle exactly like the live auto-scheduler's (every attempt to the ClickHouse
`bn.attempts_ledger`, and a recovery's break to `bn.keys` + `bn.key_break_class`, a
windowed result folding cumulatively into the same ledger cell) via the
unchanged result-handler. **`--class bias_type-position` (comma list) is REQUIRED**:
it names exactly the classes this run schedules (each must be targeting-enabled for the
source — fail loud otherwise). There is **no all-classes default**, so a run can never
schedule a class the operator did not name — in particular a `--window-mode` override
applies only to the named classes, never to an unnamed one like `common-offset`. Apart from `--window-mode` (the one-time traversal override below),
the window **plan** is the targeting policy, not a command-line knob — `--class` only
scopes *which* classes are walked, not *how*.

**Idempotency is the resume cursor alone**. The run resumes
from a persisted per-axis cursor (`bn.schedule_cursor`) that is flushed **per
key-page** once that page's chunks publish, so an interrupted run re-does at most
one page of keys; there is no per-cell attempt dedup on the windowed path. A **completed** run sits
at the axis end, and a re-run past it exits **loud** (`axis fully scheduled;
--reset to re-apply the current window-mode`) rather than silently re-emitting.
`--reset` restarts from the oldest key and re-applies each row's current
`window_mode` — a `window_mode` change is forward-only for the live path, so
applying it to the pre-enable backlog is this explicit `bn schedule --reset` (which
re-computes the prior mode's windows as accepted overlap). A class omitted from
`--class` has its `schedule_coverage` watermark left frozen, so covering it later is
this same forward-only `--reset` re-cover. `--rate R` bounds
jobs/second (`0` = unbounded) so the run can't swamp RabbitMQ or the fleet;
`--concurrency N` (`-j`) schedules `N` keys of a page in parallel. It sizes BOTH the PG
pool (to `N` + a small reserve, one knob like `bn ingest-worker`; a scheduler goroutine
holds ≤1 connection) AND the publish path: `N` AMQP connections, one per worker, each
publishing a key's chunks as one **transient batch** (pipelined confirms — the same fast
path `bn schedule-dispatch` uses for `attack.scheduled`). This is what lets a higher
`N` actually pay off: without it the producer serializes on a single channel's
persistent per-message confirm (~6.4k jobs/s regardless of `-j`). There is **no fixed
ceiling** — `N` is bounded only by the server's `max_connections` headroom (wide: the
attack-worker fleet holds no Postgres connections) and the fleet's drain rate;
raise `PG_MAX_CONNECTIONS` if you push `N` high alongside other busy controllers. Parallel keys complete out of order, but the cursor still only
advances to the page's **contiguous successful prefix**, so an interrupted parallel
run drops nothing (a later key finished out of order is re-scheduled on resume, never
skipped). `--limit N` caps the keys scanned this run; `--pubkey` restricts the
population; `--dry-run` prints the plan without publishing or advancing the cursor. Run once
per axis, including `--source @pooled` for the cross-source axis — the pooled plan
is **derived per key** from the union of its constituent sources' targeting (there
is no stored `@pooled` targeting row). Requires `--attack-params-config`
(or `BN_ATTACK_PARAMS_CONFIG`) and `--class`.

## Migrations

Schema migrations are embedded in `bn`, one migrator per store: `bn migrate
{up,down,status}` over PostgreSQL
and `bn
migrate-ch {up,down,status}` over the ClickHouse attempts ledger.
Both resolve their
connection from a flag or env var with no guessed default (`--pg-url`/`BN_PG_URL`,
`--ch-url`/`BN_CH_URL`). See [Migrations](migrations.md) for the version-tracking
model and [Database](database.md) for the schema they produce.

The one-shot `bn migrate-attempts-to-ch` (the PG→CH cutover) and its
`internal/attemptsmigrate` package are **deleted**:
the cutover is
complete, `bn.attempts` is dropped (PG migration `0043`), the ClickHouse reclaim
markers are dropped (CH migration `0003`), and the ledger is the single complete
attempt store. Running the command now errors `unknown command`.

### Ledger readers need `BN_CH_URL`

The offline attempts readers read the ClickHouse ledger, so `bn experiment` and
`bn purge` each additionally require `--ch-url`/`BN_CH_URL` (fail-loud, with a
startup ping): `bn experiment` dedup reads the ledger's attempted mask (every
outcome now), and
`bn purge` truncates the `bn.attempts_ledger` alongside its Postgres surfaces.
`bn experiment` also requires `--amqp-url`/`BN_AMQP_URL` (unless `--dry-run`) — it
direct-publishes its jobs to `attack.scheduled` (no `bn.attack_outbox`, no
relay), like `bn schedule`.

## `ethereum-extractor`

A separate Rust binary (`extractors/ethereum`) — not a `bn` subcommand —
that drives one tier-(iii) EVM L1 chain end-to-end and submits every
observed signature to a running `bn api` via gRPC `SubmitStream`. See
[Ethereum extractor](../extractors/ethereum.md) for the per-block flow,
verification model, and reorg / resume contract.

```bash
ethereum-extractor \
    --chain {ethereum|gnosis|polygon|bsc} \
    --rpc-url <ARCHIVE_NODE_JSON_RPC_URL> \
    --bn-api-url <BN_API_GRPC_URL> \
    [--rpc-concurrency N] \
    [--submit-concurrency N] \
    [--reorg-window K] \
    [--checkpoint-every N] \
    [--start-block N] [--end-block N] \
    [--state-dir <DIR>] \
    [--resume {auto|none|rebuild}] \
    [--submit-timeout-secs N] \
    [--poll-interval-secs N]
```

| Flag | Env | Notes |
|---|---|---|
| `--chain` | `BN_EXTRACTOR_CHAIN` | Selects the source name registered in `bn.sources` and the per-chain protocol arms (RPC quirks, default reorg window K). Required. |
| `--rpc-url` | `BN_EXTRACTOR_RPC_URL` | JSON-RPC endpoint of the chain's archive node. Required. |
| `--bn-api-url` | `BN_API_URL` | gRPC endpoint of the `bn api` SubmitStream server. Required. |
| `--rpc-concurrency` | `BN_EXTRACTOR_RPC_CONCURRENCY` | Block-fetch concurrency (default 4 at tip; raise for backfill). |
| `--submit-concurrency` | `BN_EXTRACTOR_SUBMIT_CONCURRENCY` | Concurrent in-flight `SubmitStream` calls (default 16, ≥1). Enqueues each block's submit and keeps fetching + recovering, so ack round-trips overlap extraction instead of serialising behind each per-block ack — the backfill throughput fix. Backpressure bounds in-flight submits to this many. |
| `--reorg-window` | `BN_EXTRACTOR_REORG_WINDOW` | Overrides the per-chain K (ethereum 128, gnosis 128, bsc 64, polygon 512). |
| `--checkpoint-every` | `BN_EXTRACTOR_CHECKPOINT_EVERY` | Blocks between atomic `progress.json` flushes (default 16). |
| `--start-block` | `BN_EXTRACTOR_START_BLOCK` | Explicit start height; overrides resume. Rejected at startup if it lands at or below the persisted reorg-buffer tip (it would crash-loop) — clear the state volume to re-seed there, or pass a height above the buffered tip. |
| `--end-block` | `BN_EXTRACTOR_END_BLOCK` | Backfill mode upper bound (inclusive). |
| `--state-dir` | `BN_EXTRACTOR_STATE_DIR` | Working directory for per-chain `progress.json` (default `./progress`). |
| `--resume` | — | `auto` (default — load existing or start fresh), `none` (refuse if existing state), `rebuild` (delete then start fresh). |
| `--submit-timeout-secs` | `BN_EXTRACTOR_SUBMIT_TIMEOUT_SECS` | Per-call gRPC `SubmitStream` timeout in seconds (default 30). Bounds the worst-case stall on a wedged `bn api`. |
| `--poll-interval-secs` | `BN_EXTRACTOR_POLL_INTERVAL_SECS` | Sleep between polling cycles when the loop has reached tip (default 2). |

Source registration is a prerequisite — register the four tier-(iii)
sources once via `bn register-source` before activating any extractor
process (the wire validator rejects bundles with an unregistered source):

```sh
bn register-source --name eth-mainnet --normalized --description "ECDSA on secp256k1 (EIP-2)"
bn register-source --name eth-gnosis  --normalized --description "ECDSA on secp256k1 (Gnosis Chain)"
bn register-source --name eth-polygon --normalized --description "ECDSA on secp256k1 (Polygon PoS)"
bn register-source --name eth-bsc     --normalized --description "ECDSA on secp256k1 (BNB Smart Chain)"
```

The `@pooled` sentinel row is installed by the consolidated PG `0001_init.sql`
baseline migration and is reserved for the cross-source attack scope.
Extractors
never emit it.
