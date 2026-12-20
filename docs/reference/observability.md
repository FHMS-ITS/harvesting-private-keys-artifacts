# Observability — metrics, dashboards, alerts

Every long-running process exposes `/metrics` on a configurable address. The
controller-side Prometheus scrapes the six long-running `bn` services directly; each worker
host runs its own Prometheus against the local `attack-worker` replicas and
`remote_write`s the series to the controller. A `node_exporter` per box
adds host RAM/disk/CPU (the OOM signal the bn metrics can't give). Grafana reads
the controller Prom — and, for the per-source success breakdown, the controller
Postgres read-only — and renders the dashboards in `deploy/grafana/dashboards/`.

## Metric naming and label discipline

Names follow `bn_<domain-concept>_<...>_<unit>`, where `<domain-concept>`
resolves to a term in [CONTEXT.md](../../CONTEXT.md). Label
cardinality: `curve`, `algo`, `bias_class`, `outcome`, `source` and `reduction` are
always OK; `pubkey` and `attack_params_id` are forbidden; `signature_count` is
borderline and avoided. High-cardinality drilldowns
go through the analysis bundle / Postgres instead of a label.

A metric-inventory test pins the metric name set of the `api`, `ingest-worker`
and `result-handler` packages (`TestMetricInventoryAndCardinality`) and of the
Rust attack-worker (`metric_inventory`), and a cardinality assertion fails if any
forbidden label sneaks in.

## Process-level labels

`telemetry.NewRegistry()` returns a fresh Prometheus registry; each
subcommand wraps it with `prometheus.WrapRegistererWith(
telemetry.ProcessLabels(binary, version, instance), reg)` so every
application metric carries:

| Label    | Value                                                            |
|----------|------------------------------------------------------------------|
| binary   | literal subcommand name (`api`, `ingest-worker`, …)              |
| version  | build revision — see below (empty when the build carries none)   |
| instance | `os.Hostname()` (Go) / `$HOSTNAME` (Rust)                        |

The standard `process_*` and `go_*` collectors registered by
`NewRegistry()` do **not** carry these labels (they are registered
before the wrap); Prometheus's scrape-time `instance` label still
identifies the source. The scrape configs set their own `binary` (`bn-api`, …) and
`instance` target labels, which win the conflict, so in Prometheus the process values
above are stored as `exported_binary` / `exported_instance`.

### The `version` label

`version` is populated only when the build passes a revision in; it is
present-but-empty otherwise (Prometheus accepts the empty string).

- **Container builds** (the production path): pass `BN_BUILD_REVISION` as a
  docker build arg. `docker-compose.yaml` forwards `${BN_BUILD_REVISION:-}` to
  both `Dockerfile.bn` (`-ldflags "-X main.version=…"`) and
  `Dockerfile.attack-worker` (`ENV BN_BUILD_REVISION`), e.g.
  `BN_BUILD_REVISION=$(git rev-parse --short HEAD) docker compose build`.
  Copy-tree container builds have no VCS info of their own, so this is
  authoritative — Go's `buildRevision()` prefers the linker-injected
  `main.version`, and Rust's `build_revision()` reads
  `option_env!("BN_BUILD_REVISION")`.
- **Local `go build` in a git tree**: the Go binary falls back to
  `runtime/debug.ReadBuildInfo`'s `vcs.revision` automatically — no build arg
  needed.

## Per-process metric inventory

Every Go subcommand that holds a PostgreSQL pool (`api`, `ingest-worker`,
`schedule-dispatch`, `result-handler`, `maintenance`, `reuse-solver`) also exports a process-common pool set,
sampled every 5 s from `pgxpool.Stat()`:

| Metric | Type | Labels |
|---|---|---|
| `bn_pg_pool_in_use` | gauge | — |
| `bn_pg_pool_max` | gauge | — |
| `bn_pg_pool_wait_total` | counter | — |

`bn_pg_pool_wait_total` accumulates `Stat().EmptyAcquireCount()` deltas — the
count of acquires that had to wait because the pool was saturated. The
`bn_pg_pool_in_use / bn_pg_pool_max` ratio is the pool-utilisation signal the
`bn-pg-pool-utilisation-high` alert watches.

Every Go subcommand that holds a RabbitMQ connection (`api`, `ingest-worker`,
`schedule-dispatch`, `result-handler`) also exports a process-common AMQP connection set,
sampled every 5 s, that surfaces the self-healing reconnection:

| Metric | Type | Labels |
|---|---|---|
| `bn_amqp_connected` | gauge | — |
| `bn_amqp_reconnects_total` | counter | — |

`bn_amqp_connected` is `1` only while **every** connection the process holds is live (the
dispatcher holds one per sweep publisher) and drops to `0` while any is reconnecting;
`bn_amqp_reconnects_total` accumulates successful reconnects. A sustained
`bn_amqp_connected == 0` is a stuck reconnect (e.g. a broker that never came back) — the signal
the `--help` liveness healthcheck cannot show.

### `bn api`

| Metric | Type | Labels |
|---|---|---|
| `bn_api_request_total` | counter | `method`, `code` |
| `bn_api_request_duration_seconds` | histogram | `method` |
| `bn_validator_reject_total` | counter | `reason` (`no_bundle`, `validate`) |

### `bn ingest-worker`

| Metric | Type | Labels |
|---|---|---|
| `bn_bundle_ingested_total` | counter | `source` |
| `bn_signature_ingested_total` | counter | `source`, `curve`, `algo` |
| `bn_ingest_path_total` | counter | `path` (`fast`, `slow`) |
| `bn_k_equals_d_recovered_total` | counter | — |
| `bn_k_equals_qx_recovered_total` | counter | — |
| `bn_k_equals_qy_recovered_total` | counter | — |
| `bn_small_nonce_recovered_total` | counter | — |
| `bn_nonce_is_hash_recovered_total` | counter | — |
| `bn_small_privatekey_recovered_total` | counter | — |
| `bn_keys_status_transition_total` | counter | `from`, `to` |
| `bn_reuse_component_skipped_total` | counter | `curve` |
| `bn_reuse_deadlock_total` | counter | — |
| `bn_pg_tx_duration_seconds` | histogram | — |

### `bn schedule-dispatch`

| Metric | Type | Labels |
|---|---|---|
| `bn_threshold_cross_total` | counter | `bias_class` |
| `bn_schedule_dispatch_backpressure_total` | counter | `reason` |
| `bn_schedule_dispatch_shard_failed_total` | counter | — |
| `bn_schedule_dispatch_poison_window_total` | counter | `source` |
| `bn_schedule_dispatch_orphan_axis_total` | counter | — |
| `bn_schedule_dispatch_published_bytes_total` | counter | `source`, `window_mode` |
| `bn_schedule_dispatch_boundary_overlap_sigs_total` | counter | `source` |

The Stage-2 fleet feed
claims
`bn.pending_schedule` axes, embeds each window's signature snapshot,
and publishes straight to
`attack.scheduled`. `bn_threshold_cross_total` is the same breakover-crossing signal the
pre-Stage-2 in-ingest drain emitted — attack-param cells newly crossing their feasibility
threshold, by `bias_class`.

`bn_schedule_dispatch_backpressure_total` counts dispatch rounds that backpressured on a saturated
`attack.scheduled` feed, by `reason`:

- `full` — the per-shard capacity gate found EVERY feed shard over its ready-backlog margin
  (`--cap-gate-msgs`, a count well under the `reject-publish` byte cap; a shard exactly at the margin
  is still reservable) and short-circuited the round **before** its `bn.signatures` read. This is the intended fleet-compute-bound steady state
  (the fleet can't consume faster), **NOT a fault**; it surfaces alongside a rising `attack.scheduled`
  depth and `bn.pending_schedule` backlog. A *sustained* rise means the fleet is the bottleneck.
- `nack` — a shard the gate had cleared filled to its `reject-publish` cap during the round's build
  and the broker nacked the publish (the rare shard-filled-during-build race); the round releases its
  leases un-advanced and retries. A sustained `nack` rate hints the gate margin is too high for the
  live message size.

The gate is shard-local — a full feed shard is skipped, not a stall, so one lagging shard (e.g. a
dead-consumer shard) never stalls the feed
to the others; only genuine global saturation (all shards full → `reason="full"`) pauses the sweep,
which then paces the retry on its poll interval.

`bn_schedule_dispatch_shard_failed_total` counts per-shard dispatch faults the sweep **isolated**
rather than let abort the whole feed: a config-fatal `LoadDispatchAxes` error (an axis whose source
has no `bn.sources` orientation, or the dispatch-cursor gap left by a skipped
`bn backfill-dispatch-cursor`), a claim aborted by its 10s timeout (a contended-claim wedge
self-repairing), or a transient store fault. (An axis with no `bn.keys`/`bn.pubkeys` row is NOT a
shard fault — it is an orphan, deleted and counted on `bn_schedule_dispatch_orphan_axis_total`
below.) One bad shard is logged (throttled per shard) + counted here + skipped, so it never aborts
the other 63 shards or the peer sweep goroutines. The shard's axes are re-offered next sweep, so a
*persistently* failing shard is a silent coverage gap — hence the `bn-dispatch-shard-failed` alert
(below).

`bn_schedule_dispatch_orphan_axis_total` counts **orphaned** axes the dispatcher deleted: a
`bn.pending_schedule` row whose `key_id` has a `bn.keys` row but no `bn.pubkeys` row — the ingest
keyCache-crash artifact (an async `bn.pubkeys` INSERT rolled back by a PG crash while the ingest
worker's in-process key cache kept the `key_id`, so later signatures wrote onto a pubkey-less
`key_id`). Such an axis can never be dispatched, so — unlike the old fail-loud that wedged the whole
shard on one poison axis — the dispatcher deletes it (CAS-guarded on its lease), logs each
`(key_id, source, claim_id)` for the recovery record, and dispatches the batch's good siblings.
`bn.signatures` is never touched. A non-zero rate means the upstream ingest keyCache durability bug
is still producing orphans.

`bn_schedule_dispatch_poison_window_total` counts **stale windows** the dispatcher skipped, by
`source`: a window whose fetched slide pool is shorter than its `signature_count` because a signature
was deleted (dedup/purge) **after** the window was scheduled. Unlike a shard fault, this does not
isolate the shard — the dispatcher drops only the stale windows, ships the buildable siblings + the
rest of the batch, and the band-based cursor advances past them so they self-clear from
`bn.pending_schedule`. A non-zero rate is a small, self-healing coverage gap worth surfacing;
sustained ⇒ a source dropping signatures under live schedules.

`bn_schedule_dispatch_published_bytes_total` counts the marshaled `AttackJob` bytes the dispatcher
published to `attack.scheduled`, by `source` and `window_mode` (`none` / `tile` / `step` / `slide` /
`tile2` / `tilehalf`; `mixed` once a shared-pool job bundles several cells' modes into one job). It is the **fleet-feed
volume** signal, attributed **per job** (`proto.Size`), not per envelope — `PackJobs` bundles jobs of
different sources/modes into one `AttackJobBatch` message, so only the per-job size carries a single
`(source, window_mode)`. The mode is the cell's **plan** mode, not "has a sweep": in the dispatcher
even a `none` cell rides the windowed embed as a 1-window plan, so it is labelled `none`. This is the
signal the shared-pool dedup
is measured on: before the dedup each
key's signatures shipped once **per `(bias_type, position)` cell** (~C× the pool); the dispatcher now
bundles a `(key, source)`'s cells into one shared-pool job that embeds the union pool once, so total
windowed bytes/source drops to ~1×. Read the C→1 change on the **aggregate** windowed bytes/source
(`tile + step + slide + tile2 + tilehalf + mixed`), not per-label — a `none` cell riding a shared pool with `tile` cells
moves its bytes from `none` into `mixed`, a bundling artifact, not a real change in volume.

`bn_schedule_dispatch_boundary_overlap_sigs_total` counts **signatures re-embedded across shared-pool
chunk boundaries**, by `source`. When a
`(key, source)`'s bundled cells exceed a per-job cap (the summed wall-time cap, default 600 s, or the
union-span embedded-signature cap) they split into multiple chunks, and consecutive chunks' union pools can overlap by up to
`MaxN − 1` signatures — the accepted residual of the C→1 dedup, **not** a coverage change (every
window is still attacked exactly once). Watch it stays a small fraction (~0.3–1.4 %) of published
windowed signatures; a sustained rise means disparate-N bundles are realising C→~1.1 rather than C→1
(expected only on sources whose cells span very different `signature_count`s).

Beyond these the
dispatcher exports only the process-common PG-pool and AMQP sets (above) and the standard `process_*` / `go_*`
collectors.

### `bn result-handler`

| Metric | Type | Labels |
|---|---|---|
| `bn_attempt_written_total` | counter | `outcome` |
| `bn_keys_status_transition_total` | counter | `from`, `to` |
| `bn_result_poison_total` | counter | `reason` (`unmarshal`, `empty_batch`, `inner_invalid`) |
| `bn_recovery_dropped_total` | counter | `reason` (the offending field, e.g. `missing_winning_reduction`) |
| `bn_attempts_write_error_total` | counter | `reason` (`context_canceled`, `insert`) |
| `bn_ch_write_error_total` | counter | `reason` (`context_canceled`, `transient`, `structural`) |

The result-handler
settles **every** attempt — SUCCESS, FAILURE, ERROR — to the ClickHouse
`bn.attempts_ledger`, and on a recovery additionally records the authoritative break
to Postgres (`bn.keys` transition + the `bn.key_break_class` HNP row) in one
transaction; the common no-recovery settle opens no Postgres transaction at all.
`bn_attempt_written_total` counts every settled attempt by `outcome` (all to the
ledger). `bn_ch_write_error_total` counts the ClickHouse ledger insert failures: a
`transient` error pauses consumption and retries with bounded backoff, while a
`structural` one (a validated value ClickHouse rejected — a bug) fails the handler
loud and it exits for the supervisor to restart, so a structural failure also
surfaces as a restart. `bn_attempts_write_error_total` is the **Postgres
break-settle** path only (`bn.keys` + `bn.key_break_class`) — the name predates the
ledger rename and is no longer a `bn.attempts` upsert. `bn_recovery_dropped_total`
is the **alert-level** counter: a SUCCESS (recovery) result rejected at validation
(a worker↔handler skew losing a genuine break), labelled by the offending field; the
handler also logs the whole marshaled message + recovered key, and the
`bn-recovery-dropped` alert fires on any increase.

`bn_keys_status_transition_total` spans **four** `to` channels — the result-handler
(`active`→`broken_hnp`, the lattice/HNP recovery), the ingest-worker's within-bundle
dup-nonce path (`active`→`broken_dupnonce`), the co-resident event-driven reuse
recovery worker (`active`→`broken_sharednonce` for cross-key reuse, `active`→`broken_dupnonce`
for cross-bundle dup), and the background reuse solver (`bn-reuse-solver`,
`active`→`broken_sharednonce`, plus `active`→`broken_dupnonce` for intra-key dup nonces, recovering the oversized cyclic cores the inline drain's node cap
skips, off the hot path) — so a `sum by (to)` over the metric spans every recovery
channel. That solver also exports `bn_reuse_solver_stuck_components_total` (per curve): a sustained
non-zero increase is a **binding signal** — a component's ±k sign search exceeds even its day-long
budget, so those keys stay unrecovered until a larger budget or new data cracks them (never a silent
drop). It complements `bn_reuse_component_skipped_total`, which is now the *actively-drained* backlog
the solver clears, not lost recoveries. `bn_reuse_solver_component_errors_total` (per curve) counts
components whose walk/solve/apply *errored* — an abort before any write, so a missing (never wrong)
result; a sustained non-zero rate needs attention, since a deterministic per-component error would
otherwise loop silently every pass. For a human view of a pass, `docker compose logs bn-reuse-solver`
shows a `loaded component` / `solved component … elapsed=…` line per **notable** component (keys ≥
`BN_REUSE_SOLVER_LOG_THRESHOLD`, default 1000 — the giants; a >5s solve logs regardless of size), an
always-on `ABORTED over budget` line for a stuck one, and a `reuse solver pass complete` summary
(`points` / `components_solved` / `keys_recovered` / `deferred` / `stuck` / `errored` /
`skipped_known_stuck` / `elapsed`) each pass — `errored` mirrors `bn_reuse_solver_component_errors_total`
above. The tiny-component backlog stays quiet so the giants are visible; lower the threshold to watch more.
The solver **self-paces**: it runs every `BN_REUSE_SOLVER_POLL_INTERVAL` (5m) while a pass still recovers
keys (backfill / a freshly-drained core), then backs off exponentially toward
`BN_REUSE_SOLVER_MAX_POLL_INTERVAL` (1h) once passes recover nothing (steady state = only re-walking the
permanently-unrecoverable residual), snapping back to 5m on the next recovery. A `reuse solver poll
cadence changed` line marks each shift; a long-quiet solver at the 1h cadence is normal, not stuck.
Each bump gates on the first-write-wins status flip (`ApplyResultBatch` / `ApplyIngestFast` /
the reuse drain report whether the transition actually applied), so a re-delivered result,
bundle, or reuse notification never double-counts. The single-signature inline breaks do
**not** flip through this metric — each has its own dedicated counter:
`bn_k_equals_d_recovered_total` (k==d), `bn_small_nonce_recovered_total` (small nonce),
`bn_nonce_is_hash_recovered_total` (k==h), `bn_k_equals_qx_recovered_total` /
`bn_k_equals_qy_recovered_total` (k==qx / k==qy — the nonce equalled a public-key
coordinate), and `bn_small_privatekey_recovered_total` (small private key), each gated on
the same `ApplyIngestFast` flip so each broken key counts once.

### `bn maintenance`

| Metric | Type | Labels |
|---|---|---|
| `bn_maintenance_vacuum_duration_seconds` | histogram | `table` |
| `bn_maintenance_last_vacuum_timestamp_seconds` | gauge | `table` |
| `bn_maintenance_dead_tuples` | gauge | `table` |
| `bn_maintenance_dead_tuples_reclaimed_total` | counter | `table` |
| `bn_maintenance_errors_total` | counter | `table` |
| `bn_maintenance_xmin_horizon_age` | gauge | — |
| `bn_pg_table_bytes` | gauge | `table` |
| `bn_pg_table_rows` | gauge | `table` |
| `bn_maintenance_table_stats_errors_total` | counter | — |

Alongside the vacuum loop, a **catalog-stats collector** runs on its own goroutine at a
coarser 30 s cadence (deliberately off the 5 s vacuum sweep and on its own connection, so a
~270-relation size scan can never delay the `bn.pending_schedule` vacuum that gates the fleet
feed). One grouped catalog read per tick exports, per top-level `bn` table with partition
leaves rolled up under their root: `bn_pg_table_bytes` (total on-disk footprint,
`pg_total_relation_size`) and `bn_pg_table_rows` (the `pg_class.reltuples` estimate summed
across leaves). Both are catalog reads — **never a `count(*)`** on a multi-billion-row table —
and power the Operator overview's *Table sizes* table and the *Queue-table depth* graph
(`bn.pending_schedule` / `bn.pending_reuse`, the Postgres analogue of the RabbitMQ queue-depth
graph). `bn_maintenance_table_stats_errors_total` makes a stalled collector alertable: a
persistently-frozen size/row gauge otherwise looks fine on the dashboard.

The dedicated VACUUM loop keeps the hot queue table `bn.pending_schedule` small when
autovacuum's shared workers are monopolized by the giant partitions' anti-wraparound
freezes. It runs `VACUUM (ANALYZE, INDEX_CLEANUP ON)`: forcing index cleanup defeats PG's
index-scan bypass, which otherwise leaves dead line pointers unreclaimed on this low-dead-ratio
table. So `bn_maintenance_dead_tuples_reclaimed_total` flat
while `bn_maintenance_dead_tuples` climbs now means a VACUUM that ran but freed nothing **despite**
forced cleanup — no longer the bypass. Disambiguate by `bn_maintenance_xmin_horizon_age`: a large
value is a pinned **xmin horizon** (a leaked long transaction) that no VACUUM can fix; a small value
points to the vacuum failsafe (XID age near wraparound) or cleanup-lock contention — but
`bn_maintenance_xmin_horizon_age` reads only `backend_xmin`, so a replication-slot/prepared-xact pin
shows only in the reclaimed-flat signal, not the age. Sweep's log emits the matching reading. A stale
`bn_maintenance_last_vacuum_timestamp_seconds` or a rising `bn_maintenance_errors_total` means the
maintainer is up but not vacuuming.

### `attack-worker`

| Metric | Type | Labels |
|---|---|---|
| `bn_attempt_duration_seconds` | histogram | `curve`, `algo`, `bias_class`, `reduction` |
| `bn_attempt_outcome_total` | counter | `curve`, `algo`, `bias_class`, `reduction`, `outcome` |
| `bn_reductions_total` | counter | `curve`, `algo`, `bias_class`, `reduction`, `outcome` |
| `bn_reductions_by_source_total` | counter | `source` |
| `bn_job_inflight` | gauge | — |
| `bn_worker_undecodable_dropped_total` | counter | — |
| `bn_worker_invalid_job_dropped_total` | counter | `reason` |
| `bn_worker_batch_jobs` | histogram | — |
| `bn_worker_batch_tail_dropped_total` | counter | — |

**Attempts vs reductions.** `bn_attempt_outcome_total` counts completed
**attempts** — one per attack-param cell in a job chunk. After the window-mode consolidation
a single `(key,
attack_params)` cell is windowed and split across many bounded chunks, so this
counter is a chunk-completion count, **not** keys/sec and not lattice work.
`bn_reductions_total` counts the actual lattice **reductions** run — the
`windows_tried` a windowed attempt performs (an attempt sweeps its windows
first-success-wins), or 1 for a `window_mode = none` attempt. It shares the
`bn_attempt_outcome_total` label set, so `rate(bn_reductions_total) /
rate(bn_attempt_outcome_total)` on the same labels is the average windows per
attempt; the two rates coincide only in `window_mode = none`. Dashboard
throughput panels plot `bn_reductions_total` (the real work rate); the
Operator overview's **total errors** tile and the durable attempts-ledger counts
keep using `bn_attempt_outcome_total`. The `outcome` label on a reductions series is the
cell's *terminal* outcome applied to all its windows (a recovered cell's failed
windows count under `OUTCOME_SUCCESS`). `bn_attempt_duration_seconds` observes
one reduction's wall time per attempt (the terminal window of a windowed chunk),
so it is per-reduction latency, sampled once per chunk.

**Work by source.** `bn_reductions_by_source_total` counts the same lattice
reductions as `bn_reductions_total`, but split by the job's `source` **only** —
no crypto/bias dimensions. It is a deliberately minimal counter (~7 series per
instance, the `source (~7)` dimension the label policy
already permits) rather than a `source` label on the outcome ladder, which would
multiply that ladder by the source count. Because it is bumped by the same
per-attempt reduction count under the job's source,
`sum(bn_reductions_by_source_total)` reconciles exactly with
`sum(bn_reductions_total)`. It powers the Lab screen's per-source work-mix panel
(`sum by (source)` of the rate, normalized to 100%). The `@pooled` sentinel
appears as its own series —
cross-source work, not a single source.

The two drop counters are settled-frontier signals: a non-zero rate means
deliveries are being dropped (undecodable proto, or a corruption-class
required-field validate-failure) rather than producing a result, which pins the
settled frontier. Alert on either being non-zero.

### `cardano-extractor`

The opt-in Cardano signature extractor (the `cardano-extractor` compose project under
`deploy/extractors/cardano/`) exposes `/metrics` on `:9100` like the bn services when run with `--metrics-addr` /
`BN_METRICS_ADDR`. It uses the `prometheus` client (text exposition), not the
attack-worker's OpenMetrics `prometheus_client`, so its counters carry the `_total`
suffix directly and no process labels.

| Metric | Type | Labels |
|---|---|---|
| `cardano_extractor_blocks_decoded_total` | counter | — |
| `cardano_extractor_sigs_extracted_total` | counter | `kind` |
| `cardano_extractor_bundles_submitted_total` | counter | — |
| `extractor_processed_height` | gauge | `chain` |
| `extractor_chain_tip_height` | gauge | `chain` |

`rate(cardano_extractor_bundles_submitted_total)` is **keys/s** — per-pubkey
`Bundle`s submitted to `bn api` (one pubkey each), a submitted-count throughput
proxy that double-counts a key across blocks / crash re-walks (O(1) memory, not a
distinct-key gauge). `sum(rate(cardano_extractor_sigs_extracted_total[5m]))` is
**sigs/s**; the `{kind}` split (`tx_vkey`, `tx_bootstrap`, `byron_tx`, `opcert`,
`kes_leaf`, `byron_block`, `byron_dlgcert`) confirms the era-specific populations
stay non-zero. The solana
service serves **schedule** gauges (`solana_ingest_epochs_done` / `_scheduled` /
`_current_epoch` / `_epochs_completed_total`) from its long-lived Python driver
on `:9100`, not throughput counters — its per-epoch Rust extractor is short-lived
with no `/metrics` endpoint, so Solana's per-signature throughput is read on the
ingest side (by source). The ethereum extractor serves throughput counters
directly — see below.

### `ethereum-extractor`

The opt-in EVM extractor (the `ethereum-extractor` compose project under
`deploy/extractors/ethereum/`) serves `/metrics` on
`:9100` like the cardano one, through the same `prometheus` client (so `_total`-suffixed
counters, no process labels). One process drives one chain, and every counter carries a
const `chain` label, so a multi-chain deploy scraped through one job stays separable.

| Metric | Type | Labels |
|---|---|---|
| `ethereum_extractor_bundles_submitted_total` | counter | `chain` |
| `ethereum_extractor_extracted_total` | counter | `chain`, `kind` |
| `ethereum_extractor_skipped_total` | counter | `chain`, `reason` |
| `ethereum_extractor_mismatch_total` | counter | `chain`, `kind` |
| `ethereum_extractor_reorg_events_total` | counter | `chain`, `depth_bucket` |
| `extractor_processed_height` | gauge | `chain` |
| `extractor_chain_tip_height` | gauge | `chain` |

`rate(ethereum_extractor_bundles_submitted_total)` is **keys/s**;
`sum(rate(ethereum_extractor_extracted_total[5m]))` is **sigs/s** (the `{kind}` split is
`outer_tx`, `auth7702_verified`, `auth7702_not_applied`, `auth7702_other_delegation`,
`auth7702_verify_unavailable`). The `skipped_total{reason}` values are `no_signature`,
`auth_no_signature`, `auth_bad_parity`, `auth_unrecoverable`, and `unsupported_envelope`
— fail-soft skips of tolerated wild data, never a halt.
`ethereum_extractor_mismatch_total` must stay 0 — a non-zero value is an **outer-tx**
address-derivation verify failure that halts the block. The **inner-auth** path has no
ground-truth address, so its digest correctness rests on monitoring instead of a hard gate:
three alerts fire on `auth7702_verified` stuck at 0 while auths are emitted (a
systematic auth-digest bug), a sustained `auth_unrecoverable` skip rate, and any
`unsupported_envelope` skip (a new tx type needing a classify arm). **Gnosis runs the same
binary** (`chain="gnosis"`; mainnet is `chain="ethereum"`) as a separate process/endpoint (the
`gnosis-extractor` compose project), scraped as a second target under the `ethereum-extractor`
job and split by `chain`.

### `bitcoin-extractor`

The bitcoin extractor (`bitcoin_sig_extract`) serves `/metrics` on `:9100` like the others
when run with `--metrics-addr` / `BN_METRICS_ADDR` (empty/unset = off; the bind is
**fail-loud at startup**). Same `prometheus` client (so `_total`-suffixed counters, no
process labels). The const `chain` label is the `--source` string (`bitcoin`/`litecoin`/…),
so a multi-fork deploy scraped through one target stays separable (`bitcoin_extractor_*`).

| Metric | Type | Labels |
|---|---|---|
| `bitcoin_extractor_blocks_processed_total` | counter | `chain` |
| `bitcoin_extractor_signatures_submitted_total` | counter | `chain` |
| `bitcoin_extractor_bundles_submitted_total` | counter | `chain` |
| `bitcoin_extractor_reorg_events_total` | counter | `chain`, `depth_bucket` |
| `bitcoin_extractor_orphans_total` | counter | `chain`, `reason` |
| `extractor_processed_height` | gauge | `chain` |
| `extractor_chain_tip_height` | gauge | `chain` |

`rate(bitcoin_extractor_bundles_submitted_total)` is **keys/s** — per-pubkey `Bundle`s
submitted to `bn api` (one pubkey each), the same submitted-count throughput proxy as the
other extractors (double-counts a key across blocks / reorg re-extractions; O(1) memory, not
a distinct-key gauge). `rate(bitcoin_extractor_signatures_submitted_total)` is **sigs/s** and
`rate(bitcoin_extractor_blocks_processed_total)` is **blocks/s**.
`reorg_events_total{depth_bucket}` counts ring-buffer divergences by a coarse depth
bucket; `orphans_total{reason}` is the operator-facing complement to the orphan JSONL (a
rising `no_candidate_verified` / `invalid_hashtype` rate is the "wrong chain / sighash bug"
signal — see [docs/extractors/bitcoin.md](../extractors/bitcoin.md)). The extractor runs as
the `bitcoin-extractor` docker-compose project (co-located with bitcoind and the controller),
joins the controller's docker network, and is scraped in-network as the `bitcoin-extractor` job.

### Extractor chain-sync gauges (shared)

The three streaming chain-followers (bitcoin, ethereum, cardano) also each emit two
**shared, generically-named** gauges — same metric name across all three, differentiated only
by the `chain` label — so a single cross-chain "are we caught up?" query needs one expression,
not a per-chain `or`:

| Metric | Type | Labels |
|---|---|---|
| `extractor_processed_height` | gauge | `chain` |
| `extractor_chain_tip_height` | gauge | `chain` |

`extractor_processed_height` is the highest block handed to the submit pool (bitcoin,
ethereum) or the server-acked watermark slot (cardano);
`extractor_chain_tip_height` is the current chain tip observed that poll cycle;
`extractor_chain_tip_height - extractor_processed_height` is how far behind the tip the
extractor is (0 = caught up). Both are set once per poll cycle (and live per-block during a
long catch-up), so they cost the hot path a single atomic store. **Unit is chain-native:**
block height for bitcoin/ethereum, absolute **slot** for cardano (which has no block-height
notion) — the metric name says "height" for both, and the Operator-overview *Chain sync* table
labels the unit. These feed that table (below); solana is excluded (its epoch-based schedule
gauges already serve the same purpose).

### `shared-pot-controller`

The dynamic shared-pot rate controller serves `/metrics` on `:9110`. It runs as
the `shared-pot` docker-compose project (default-OFF), joins the controller network like the
extractors, and is scraped in-network as the `shared-pot-controller` job. All series are
gauges reflecting the latest control tick.

| Metric | Type | Labels |
| --- | --- | --- |
| `pot_controller_rate` | gauge | — |
| `pot_controller_drain_rate` | gauge | — |
| `pot_controller_capacity_est` | gauge | — |
| `pot_controller_queue_ready` | gauge | — |
| `pot_controller_queue_unacked` | gauge | — |
| `pot_controller_error` | gauge | — |
| `pot_controller_degraded` | gauge | — |
| `pot_controller_ceiling_pinned` | gauge | — |
| `pot_controller_regime` | gauge | `regime` (`fill`/`hold`/`drain`/`highwater`) |

`pot_controller_rate` is the pot rate the controller is currently seeding (bundles/s);
`pot_controller_drain_rate` is the EWMA of the drain happening *right now* (used only for the
highwater cut), while `pot_controller_capacity_est` is the peak-hold of that drain — the
**operating point** the rate is built on, which holds the worker's true capacity through the
empty-queue stretches instead of collapsing to idle demand. `pot_controller_queue_ready`
is the setpoint variable. `pot_controller_error` = 1 while a
signal read failed (holding the last-good rate), `pot_controller_degraded` = 1 while holding
or a pot write is unavailable. `pot_controller_ceiling_pinned` = 1 is the loud escalation: the
single-process `bn-ingest-worker` is the bottleneck — the `bn-shared-pot-ceiling-pinned` alert
fires off it, and the fix is to scale ingest, never to raise `RATE_CEILING`.

### Host metrics (`node_exporter`)

The bn services export only per-process RSS (`process_resident_memory_bytes`)
and the Rust attack-worker exports none, so the application metrics cannot
answer "is a **box** about to OOM?". A `node_exporter` runs one container per
physical box (it carries **both** the `controller` and `worker` compose
profiles, so an all-in-one host runs a single instance) and exposes the
standard host series — `node_memory_MemAvailable_bytes` / `_MemTotal_bytes`,
`node_filesystem_avail_bytes` / `_size_bytes`, `node_load1`,
`node_cpu_seconds_total` — which power the Operator Overview's OOM / disk /
CPU panels and the `bn-host-*` alerts. The controller's Prometheus scrapes its
local exporter directly (tagged `host=controller`); each worker host's carries
that box's `host` external label, so a per-host view is `… by (host)` across the
fleet.

That container-network `node_exporter` reads `/proc/net/dev` in its **own**
netns, so its netdev series cover only the container's `eth0`/`lo` — the host
NICs (notably the **wg0** fleet-feed tunnel) are invisible. A controller-only
sibling **`node-exporter-host`** (compose service, `network_mode: host`, **netdev
collector only**) runs in the host netns and exposes
`node_network_{transmit,receive}_bytes_total{device="wg0",…}` for the real
interfaces. A bridged Prometheus can't reach a host-network process by service
DNS, so the scrape targets `host.docker.internal:9100` (job `node-exporter-host`,
via `prometheus-controller`'s `extra_hosts: host-gateway`) at a **5s** interval so
short tunnel spikes stay visible. A host-network process gets none of Docker's
published-port firewall bypass, so this needs a **ufw allow** for the bridge
subnet → 9100 (`sudo ufw allow from <bridge-subnet> to any port 9100 proto tcp`);
without it the target reads down with `context deadline exceeded`.

## Datasources

Grafana provisions three datasources (`deploy/grafana/provisioning/datasources/`):

- **Prometheus** (`uid: prometheus`) — the controller Prom; every metric
  dashboard reads it.
- **Postgres** (`uid: postgres-controller`) — read-only, for the Operator
  Overview's *recovered keys* and *HNP successes by source × bias_class* panels.
  The attack-worker's outcome counters carry no `source` label (only
  `bn_reductions_by_source_total` does, without an outcome),
  so a per-source recovery breakdown cannot come from Prometheus; it is read from
  `bn.key_break_class` (the HNP break, `class = 1`, carries its winning bias in the
  `replay` blob — `replay->'bias'`). The datasource logs in as
  `bn_grafana_ro` — a restricted role holding only `pg_read_all_data` (SELECT,
  never write), bootstrapped idempotently by the `bn-grafana-role` compose
  one-shot. It reuses `POSTGRES_PASSWORD` (a distinct role for least privilege,
  sharing the secret so there's no second credential to sync); Grafana
  interpolates `$BN_PG_DSN_*` from its container env into the datasource config.
- **ClickHouse** (`uid: clickhouse-controller`) — read-only, for the durable
  per-attempt reads the ledger owns:
  the Key-detail per-cell attempt history, a `GROUP BY` the 7-column natural key
  with `min(outcome)` (SUCCESS-precedent).
  It logs in as `bn_grafana_ro` over the native port; Grafana interpolates
  `$BN_CH_DSN_*` from its container env.

## Dashboards

Four Grafana dashboards under `deploy/grafana/dashboards/`, provisioned
read-only into a "Biased Nonces" folder (the four former per-process boards —
api / ingest-worker / attack-worker / result-handler — were consolidated into the
Operator overview, salvaging their still-useful panels such as attempt p95/p99 by
curve × bias_class):

- `pipeline-overview.json` — the **Operator overview**, the single dense pane
  answering "is the system OK right now?". Nine bands. A tight **Fleet health**
  tile grid: workers alive, per-host worker count (red below full strength),
  queues stalled, **total errors** (`sum(bn_attempt_outcome_total{outcome="OUTCOME_ERROR"})`
  — a running count, not a ratio), fleet utilization, reductions/s, broker connected
  (`bn_amqp_connected`), PG pool saturation, AMQP reconnects, PG pool waits, batch
  size (≈ K, `bn_worker_batch_jobs`), batch tail-drop, and the PG-maintenance signals
  (xmin-horizon age, dead tuples, time-since-vacuum, PG tx p95). **Recoveries**: total
  keys recovered shown in full, a **Recovered by source × algo (break-class matrix)**
  table over `bn.key_break_class`, resolving each broken key's `algo` with a per-key
  `LEFT JOIN LATERAL (… bn.keys … LIMIT 1)` index probe (distinct broken keys per
  (source, algo) split into the eight break-class columns (incl. k==qx / k==qy);
  a multi-cause key counts under each of its
  columns, so they need not sum to the DISTINCT total). **Keep the LATERAL**: a plain
  `LEFT JOIN bn.keys` here has no `status` filter to reach `idx_keys_recovered`, so the
  planner falls back to a full parallel seq scan of the ~0.5 B-row partitioned `bn.keys`
  on every refresh (the panel hangs on stale data); the LATERAL forces a nested-loop PK
  index probe per broken key. Then the `Recovered keys` list (pubkey, curve, algo, cause,
  …) whose
  pubkey cell links into the Key detail dashboard, and the Postgres HNP source ×
  bias_class table.
  **Throughput & queues** (ingest-vs-attack work, queue depth + consumers by queue,
  per-source ingest incl. bundle rate — with the shared-pot controller's current
  aggregate cap `sum(pot_controller_rate)` overlaid as a dashed reference line; it is a
  bundles/s ceiling over the summed pot-governed extractors, so it lines up with the
  bundle-rate series, not the signatures/s series, and only shows once the shared-pot
  project is stood up). **Attack internals** (attempt p95/p99 by
  curve × bias_class — the capacity leading indicator that climbs before the queues
  back up; it reads the `curve_bias_class:bn_attempt_duration_seconds_bucket:rate5m`
  recording rule, not the raw histogram, see [Recording rules](#recording-rules) —
  *Sigs/s by extractor* (per-second signatures each opt-in extractor produces, from the
  extractor-native counters: `cardano_extractor_sigs_extracted_total`, split by `chain`
  `ethereum_extractor_extracted_total`, and `bitcoin_extractor_signatures_submitted_total`
  → cardano / ethereum / gnosis / bitcoin), threshold-cross by
  bias_class). **Host health** (OOM /
  disk / CPU from node_exporter). **Storage & queue-table depth** (a *Table sizes* table
  over `bn_pg_table_bytes` — every `bn` table's total footprint, partitions rolled up under
  their root, sorted descending — and a *Queue-table depth* graph plotting `bn_pg_table_rows`
  for `bn.pending_schedule` / `bn.pending_reuse` over time, the Postgres analogue of the
  RabbitMQ queue-depth graph; both from the `bn maintenance` catalog-stats collector, no
  `count(*)`). **Extractor chain sync** (a *Chain sync — processed vs tip* table: one row per
  streaming extractor with `processed | tip | behind` from the shared
  `extractor_processed_height` / `extractor_chain_tip_height` gauges, `behind = tip - processed`
  colored green→red; cardano's numbers are slots, bitcoin/ethereum blocks). Each target is read
  through `last_over_time(...[30d])` (the controller Prometheus retention) so a staleness marker
  (extractor restart / scrape gap) does not blank the row — an extractor never unpublishes a block,
  so the last value stays authoritative until the next poll; a row goes absent only once the last
  sample ages out of retention, i.e. the extractor published nothing for the full 30d. Recovery counts
  read from Postgres, durable across a
  service restart; every tile carries a terse label, not decision/history prose (that
  lives here). **Fleet tunnel (wg0)** — the controller's WireGuard
  fleet-feed tunnel throughput from `node-exporter-host`: TX
  (`node_network_transmit_bytes_total{device="wg0"}`) is the `attack.scheduled` feed
  out to the workers, RX the results/acks back. Each direction is two lines: a
  raw `irate` (spikey, ~5s scrape resolution, to catch bursts) and a 60s
  moving-average `rate` (the smoothed trend, drawn thicker). **Findings log** — a
  Prometheus table of **break events over time**: one row per 1-minute bucket in which
  ≥1 key of a given type broke, newest first, with the count (`keys broken`) in that bucket.
  The timestamp is **honest** — the scrape at which the break counter ticked up (~scrape
  resolution), not `bn.keys.updated_at` (which drifts forward on every later signature a
  broken key receives, `internal/pgstore/pgstore.go` unconditional bundle UPDATE), so Postgres
  cannot supply a true per-break time without a schema change (`bn.key_break_class` has no
  timestamp). It covers every break type — HNP / reuse (dup-nonce) / reuse (shared-nonce)
  from `bn_keys_status_transition_total{to}`, and k==d / small-nonce / k==h / k==qx / k==qy
  from the dedicated ingest counters — each `round(sum(increase(…[$__interval])))` tagged with
  a `type` via `label_replace`, `or`-combined into one range query, then shaped to a long table
  (`labelsToFields` → `merge` → filter `≥1` → sort Time desc). It is **aggregate-only**: these
  counters carry no `pubkey` or `source` label, so it answers *when* / *what type* / *how
  many*, never which key or which source — the `Recovered keys` table remains the per-key view.
  Spans the 30d Prometheus retention; breaks are irregular, so a narrow window is often empty.
  Beside it, **HNP recoveries — full attempt record** is the authoritative complement: a
  ClickHouse table (`clickhouse-controller`) of every HNP/lattice recovery
  (`bn.attempts_ledger`, SUCCESS), newest first, with the complete winning-attempt record —
  `completed_at` (the real break time), `pubkey`, `source`, `curve`, `algo`, `bias`
  (type/position) + `bias_bits`, window size (`signature_count`), `normalized`, `reductions`,
  `wall_s`, `job_id`. Unlike the Prometheus table it **never drops an event** (that one
  undercounts around worker restarts, because `increase()` can't bridge a counter series that
  ends and a new replica's that starts at 0) and it carries `pubkey` + `source`; its limit is
  the mirror image — **HNP-only**, since the trivial inline breaks never create a ledger attempt.
  It reads the AggregatingMergeTree correctly (`GROUP BY` the 7-column natural key,
  `HAVING min(outcome)=1`) and stays off a full-ledger scan by bounding to pubkeys that
  succeeded in the window (an `outcome=1` pre-filter feeding a PK-indexed re-scan). `pubkey`
  links into Key detail.
- `key-detail.json` — the **Key detail** drill-down, a `$pubkey`-templated
  dashboard (Postgres + ClickHouse) showing everything about one recovered key: the
  per-source `bn.keys` rows + recovered private key, the recovery
  profile + provenance (`bn.key_break_class` — the per-cause `class` rows and the
  `replay` blob's winning `(r, msg_hash)` set that broke it),
  every attempt against it (the ClickHouse `bn.attempts_ledger`, self-describing —
  the bias columns are the row's natural key, collapsed per cell with `min(outcome)`
  so SUCCESS and FAILURE/ERROR cells split into two tables, no join needed), and its
  signatures (`bn.signatures`, first 500) with their per-signature provenance
  metadata (blk/tx/…). Reached by clicking a pubkey in the Overview's
  `Recovered keys` list, or by picking from its own dropdown. Surfaces
  secret key material — loopback-only by design.
- `lab-screen.json` — the **Lab screen**, a public wall-display dashboard
  (research progress as the hero — keys recovered, signatures analysed,
  recovered-by-cause, and a per-source **By source** table — over Hosts
  and Live bands). The By source table carries, per source,
  `keys | signatures | recovered | trivial | hnp`: `trivial` = keys with any
  degenerate break class (2–8, counted once), and `hnp` = HNP-only keys (class 1, no
  degenerate — trivial wins). A `@pooled` row is included; because `bn.keys.status` is
  pubkey-level, `trivial + hnp` need not equal `recovered` for multi-source keys.
  "Public" is a property
  of its **panels**, not of any isolation: every query is aggregate-only,
  so no pubkey or recovered private key ever reaches the screen, unlike the
  Overview's `Recovered keys` list or the Key detail drill-down. Progress
  reads durable, restart-proof totals from Postgres — recovered counts from
  the `idx_keys_recovered` index, and the per-source **volume** (keys /
  signatures) from the `bn.source_stats` rollup rather than a full scan of
  the ~1B-row `bn.keys` (see [Database](database.md)); recovery figures are
  shown in full (grouped digits, not SI-abbreviated), and recovered-by-cause
  is ranked descending. Health is a compact Prometheus band (structurally
  secret-free): one
  small bar chart **per host** (repeated over a hidden, alphabetically-sorted
  `host` template variable, with cpu / mem / disk **used-%** on the x-axis and
  red at ≥ 90 %), one small ready/unacked graph
  per queue (`attack.result` / `attack.scheduled` / `sig.ingest`), a
  reductions/s graph (`bn_reductions_total`, the real lattice-work rate), a
  **Work mix by source** graph, and a
  per-host worker-count list (a Stat panel, which auto-fits every host without
  scrolling). The **Work mix by source** graph plots the
  fleet's reductions/s split by source (`bn_reductions_by_source_total`) and
  normalized to 100 %, so the screen shows which signature sources the workers
  are chewing through right now and how the mix shifts over time (the `@pooled`
  slice is cross-source work, not one blockchain). The worker-count panel orders hosts with `sort_by_label()`, which
  needs Prometheus's `--enable-feature=promql-experimental-functions` (set on the
  `prometheus-controller` command in `docker-compose.yaml`). Built for a kiosk
  browser (dark theme, 30 s refresh, 6 h window, single no-scroll screen).
- `extractors.json` — the **Extractors** dashboard (Prometheus), signature-producer
  throughput: keys/s and sigs/s stat tiles, a keys/s-vs-sigs/s timeseries, and
  sigs/s split by source population, over the `cardano_extractor_*`, `ethereum_extractor_*`
  (split by `chain` — `ethereum` and `gnosis`), and `bitcoin_extractor_*` metrics.
  The solana service exposes schedule gauges (`solana_ingest_*`) from its driver, not
  the `*_extractor_*` throughput counters this dashboard charts, so it does not appear
  in these throughput panels; Solana's per-signature throughput is visible on the ingest
  side (by source). Each `*-extractor` scrape target is down
  (harmless) when its opt-in compose project is not running.

## Alerts

Sixteen Grafana Unified Alerting rules under
`deploy/grafana/provisioning/alerting/rules.yaml` (single-operator
scope; no Alertmanager). Operator-tunable thresholds:

- **bn-validator-reject-spike** — `sum(rate(bn_validator_reject_total[5m])) > 1`
  for 5m. Sustained validator rejects point at extractor misbehaviour.
- **bn-attempt-error-rate-high** — ERROR / total of `bn_attempt_outcome_total` > 5% for 5m.
  ERROR is distinct from FAILURE; a sustained ERROR spike means reductions are erroring
  or jobs are hitting the per-delivery dispatch deadline. A job with malformed embedded
  signatures is dropped onto `bn_worker_invalid_job_dropped_total` instead, and an
  attempt whose inline attack param fails to resolve is not counted in this metric.
- **bn-pg-pool-utilisation-high** — `bn_pg_pool_in_use / bn_pg_pool_max > 0.8`
  for 5m. A saturated PG pool back-pressures every ingest/result transaction;
  fires per process via the pool gauges above.
- **bn-attempts-write-error-rate-high** —
  `sum(rate(bn_attempts_write_error_total[1m])) / sum(rate(bn_attempt_written_total[1m])) > 0.01`
  for 1m. Result-handler **Postgres break-settle** failures (`bn.keys` +
  `bn.key_break_class`) per attempt settled to the ledger (the `sum()`s collapse
  `reason`/`outcome` into one ratio). Sustained failures mean breaks aren't landing;
  the handler nacks for redelivery, so the `attack.result` queue also grows.
- **bn-recovery-dropped** — `sum(increase(bn_recovery_dropped_total[5m])) > 0`. A
  SUCCESS (recovery) result was rejected at validation — a worker↔handler version skew
  losing a genuine break. Inspect `bn_recovery_dropped_total` by `reason` for the
  offending field and the result-handler logs for the full message + recovered key;
  redeploy the workers to HEAD and re-attack the affected axis (`bn schedule --class <classes> --reset`).
  No recovery is permanently lost (the signatures are durable in `bn.signatures`), but
  HNP findings stall until it is fixed.
- **bn-scheduled-queue-growing** —
  `deriv(sum(rabbitmq_queue_messages_ready{queue=~"attack\\.scheduled(\\.\\d+)?"})[10m:1m]) > 0`
  for 10m (summed across the feed shards). `attack.scheduled` is bounded
  by a `reject-publish` byte cap, so it can no longer grow toward the memory watermark — it fills to
  the cap (fed, healthy) and plateaus. A *sustained* 10m rise below the cap points at the dispatcher
  ramping up after a lull; a fleet that genuinely can't keep up shows instead as a growing
  `bn.pending_schedule` backlog (the dispatcher's capacity gate backpressures before the cap —
  `bn_schedule_dispatch_backpressure_total{reason="full"}` — and leaves the axes in
  `bn.pending_schedule`), not runaway queue growth.
- **bn-dispatch-shard-failed** — `sum(rate(bn_schedule_dispatch_shard_failed_total[5m])) > 0` for
  15m. The schedule-dispatch worker **isolates** a per-shard fault (an axis whose source has no
  `bn.sources` orientation, an unreconciled dispatch cursor, a claim aborted by its 10s timeout, or a
  transient store fault) instead of aborting the whole
  sweep — one bad shard can no longer starve the fleet. The trade: an isolated shard's axes are
  skipped, so a *persistently* failing shard is a silent coverage gap (that key's windows never reach
  `attack.scheduled`). A sustained non-zero rate ⇒ a stuck axis needing repair (register the
  missing source, or run `bn backfill-dispatch-cursor`), or Postgres unreachable (every shard fails
  at once). It does not self-heal — the axis re-fails until repaired.
- **bn-dispatch-poison-window** — `sum(rate(bn_schedule_dispatch_poison_window_total[5m])) by (source) > 0`
  for 5m. The dispatcher is dropping stale windows (a signature deleted after the window was
  scheduled); it self-heals, but a sustained rate means a source is removing signatures under live
  schedules.
- **bn-result-queue-growing** —
  `deriv(sum(rabbitmq_queue_messages_ready{queue=~"attack\\.result(\\.\\d+)?"})[10m:1m]) > 0` for 10m
  (summed across the result shards). The result path is deliberately **uncapped**
  (transient, RAM-resident), so this is its only guard against an unbounded on-broker backlog that
  would degrade the shared broker and starve the feed. The usual cause is a correlated ClickHouse
  transient stalling every handler at once; remediate by scaling **up** `bn-result-handler`
  replicas (drain the downstream) — never cap or throttle the fleet.
- **bn-host-oom-imminent** —
  `100 * node_memory_MemAvailable_bytes / node_memory_MemTotal_bytes < 10` for
  5m. Per box (the firing instance's `host` label names it); a worker box's
  ≈200 reduction instances are the usual risk. Needs `node_exporter`.
- **bn-host-disk-low** — worst real filesystem per host (tmpfs/overlay excluded)
  `< 10%` free for 5m. A full `DATA_DIR` wedges Postgres WAL / RabbitMQ store /
  Prometheus TSDB.
- **bn-queue-consumers-zero** (critical) —
  `rabbitmq_queue_messages_ready > 0 and on(vhost,queue) rabbitmq_queue_consumers == 0`
  for 2m. A queue with a ready backlog and no consumer draining it — the hard
  stall the deriv-based depth alerts miss (a fully stalled queue sits flat). The
  firing `queue` label names which stage is down (worker fleet, ingest-worker, or
  result-handler). Each
  attack-worker consumes only the ONE feed shard it owns, so this is also the guard that
  every `attack.scheduled[.k]` shard has ≥1 live worker (a stranded feed shard means N is
  not ≪ the fleet, or a shard's workers all died) — treat it as a hard page during and
  after a fleet redeploy.
- **Extractor and shared-pot alerts** — `bn-eth-extractor-auth-digest-broken` (auth sigs emitted
  but `auth7702_verified` rate 0, 15m rate, for 30m), `bn-eth-extractor-auth-unrecoverable`
  (`auth_unrecoverable` skips > 0.5/s over 15m, for 15m), `bn-eth-extractor-unsupported-envelope`
  (any `unsupported_envelope` skip over 1h, for 5m) — see [`ethereum-extractor`](#ethereum-extractor) —
  and `bn-shared-pot-ceiling-pinned` (`max(pot_controller_ceiling_pinned) == 1` for 5m) — see
  [`shared-pot-controller`](#shared-pot-controller).

## Scrape topology

- **Controller** runs one Prometheus (`deploy/prometheus/controller.yml`) that scrapes the six
  `bn-*` services (static targets, except the replicated `bn-schedule-dispatch` and
  `bn-result-handler`, which `dns_sd_configs` resolves to one target per replica) + RabbitMQ +
  the controller's local `node-exporter` (and the
  host-netns `node-exporter-host` for host NIC metrics incl. wg0, via
  `host.docker.internal:9100`) — plus the opt-in
  `cardano-extractor`, `ethereum-extractor` (carrying both an `ethereum-extractor` and a
  `gnosis-extractor` target), `bitcoin-extractor`, `solana-extractor` and `shared-pot-controller`
  when their co-located projects are up (static targets that simply read down otherwise) — and receives each
  worker host's series via `remote_write` (`--web.enable-remote-write-receiver`).
- **Each worker host** runs its own Prometheus
  (`deploy/prometheus/host.yml`) that discovers local `attack-worker`
  replicas via `docker_sd_configs` over the Docker socket (enumerating
  containers, since a single `dns_sd` A-record truncates at ~256 replicas;
  a `docker compose --scale attack-worker=N` is picked up within one
  refresh), scrapes its local `node-exporter` as a static target, and
  `remote_write`s both to the controller at `${CONTROLLER_HOST}:9090`.
- **Adding a worker host** needs no controller edit: the host starts
  pushing on its own, its series tagged with a per-host `host` label.

## Recording rules

The controller Prometheus loads `deploy/prometheus/rules.yml` (`rule_files:` in
`controller.yml`, mounted read-only alongside it). Recording rules pre-aggregate
histograms that are low-cardinality **per worker process** but explode across the
~1000-worker fleet once `remote_write` attaches the per-replica
`instance`/`exported_instance` labels.

- `curve_bias_class:bn_attempt_duration_seconds_bucket:rate5m` =
  `sum by (le, curve, bias_class) (rate(bn_attempt_duration_seconds_bucket[5m]))`.
  The raw `bn_attempt_duration_seconds_bucket` is ~186 k series fleet-wide, so a
  6h/30s **range** query of `histogram_quantile()` over it loads rate() across all
  186 k series at every step and exceeds `--query.max-samples` (50 M) → Prometheus
  returns HTTP 422 and the "Attempt p95/p99" panel is permanently blank. The rule
  evaluates the fleet-wide sum once per eval (a cheap **instant** evaluation) into
  ~100 series (`le` retained for the quantile), which the panel range-queries for
  free. `instance` is deliberately **not** dropped at the host scrape — the
  per-instance `bn_job_inflight` series count is what the Fleet-health tiles
  ("Workers alive", "Workers / host", "Fleet utilization") count over, so each worker
  instance must stay a distinct series; the cardinality is a problem only for this
  one histogram.
