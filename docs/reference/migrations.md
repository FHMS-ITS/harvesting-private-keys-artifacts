# Migrations

All schema migrations live **inside the `bn` binary** and are compiled in via
`//go:embed`, so nothing is downloaded at runtime and migrations are never applied
on service startup — they are an explicit operator action. There are **two
migrators**, one per store: `bn migrate` over PostgreSQL (the primary store), and `bn
migrate-ch` over ClickHouse (the attempts ledger).

```bash
bn migrate up      # apply all pending PostgreSQL migrations
bn migrate down    # roll back the most recent one
bn migrate status  # applied vs. pending
```

The connection string is a required input — there is no guessed default:

| Command | Flag | Env var |
|---|---|---|
| `migrate` | `--pg-url` | `BN_PG_URL` |
| `migrate-ch` | `--ch-url` | `BN_CH_URL` |

The pixi tasks `db-migrate-up` / `-down` / `-status` wrap the PostgreSQL migrator
and read the env var.

## PostgreSQL — goose

`migrate` drives [goose](https://github.com/pressly/goose) over the embedded
filesystem. Migration files use goose's native single-file format,
`NNNN_description.sql`, with `-- +goose Up` and `-- +goose Down` sections.
goose tracks applied versions in its own `goose_db_version` table in the
`public` schema — so rolling the `bn` schema all the way down does not wipe the
version log. `0001_init.sql` is the baseline (the whole `bn` schema — all nine
tables); the rest are incremental migrations applied in place to the live
database:

| Version | File | Change |
|---|---|---|
| `0001` | `0001_init.sql` | Baseline: the `bn` schema and all nine tables. |
| `0002` | `0002_attempts_success_idx.sql` | Partial index `idx_attempts_success` on `bn.attempts` for the Operator Overview recovery panels (dropped with `bn.attempts` by `0043`). |
| `0003` | `0003_attack_params_active_unique.sql` | Promotes `idx_attack_params_active` to `UNIQUE` (the active-set invariant). |
| `0004` | `0004_keys_recovered_idx.sql` | Partial index `idx_keys_recovered` on `bn.keys (status, pubkey) WHERE status > 1`. |
| `0005` | `0005_signatures_metadata.sql` | Adds the nullable `metadata` JSONB column to `bn.signatures`. |
| `0006` | `0006_attempts_error_idx.sql` | Partial index `idx_attempts_error` on `bn.attempts` for the `OUTCOME_ERROR` breakdown (dropped with `bn.attempts` by `0043`). |
| `0007` | `0007_eddsa.sql` | Widens the curve/algo `CHECK`s to `curve BETWEEN 1 AND 9` / `algo IN (1, 2, 3)` on `bn.keys`, `bn.attack_params`, `bn.pubkeys`, `bn.attempts` (the last later dropped by `0043`) to admit EdDSA (see [constants](constants.md)). |
| `0008` | `0008_experiments.sql` | Adds `bn.experiments` / `bn.experiment_jobs` — the imperative `bn experiment` dispatch provenance. |
| `0009` | `0009_sweeps.sql` | Adds `bn.sweeps` / `bn.sweep_jobs` / `bn.sweep_attempts` — the sliding-window sweep run registry and (originally) its sweep-scoped result ledger. `bn.sweep_attempts` is later retired by `0019`; the whole registry is later dropped by `0028`. |
| `0010` | `0010_nonce_reuse.sql` | Adds the reuse ledger `bn.nonce_reuse` / `bn.nonce_reuse_members`, the `idx_signatures_r` probe index and the `bn.reuse_cursor` tailing cursor, and widens the recovery-cause / key-status `CHECK`s for cross-key reuse. The index and cursor are dropped by `0015`. |
| `0011` | `0011_reuse_detector_perf.sql` | Adds `idx_signatures_received_at` for the reuse detector's tail and backfills `bn.nonce_reuse`'s `member_count` / `distinct_key_count` / `kind`. The index is dropped by `0015`. |
| `0012` | `0012_small_nonce.sql` | Widens the recovery-cause / key-status `CHECK`s for the small-nonce break. |
| `0013` | `0013_nonce_registry.sql` | Adds the Postgres `(curve, r)` nonce registry `bn.nonce_seen` (128 hash partitions) and its `bn.registry_seed` readiness marker. `bn.nonce_seen` is dropped by `0042` for the embedded RocksDB registry, `bn.registry_seed` by `0048`. |
| `0014` | `0014_reuse_members_pubkey_idx.sql` | Adds `idx_nonce_reuse_members_pubkey` on `bn.nonce_reuse_members (pubkey)`; replaced by the covering index of `0046`. |
| `0015` | `0015_drop_detector_artifacts.sql` | Drops the cursor-tailing reuse detector's artifacts: `idx_signatures_received_at`, `idx_signatures_r` and `bn.reuse_cursor`. |
| `0016` | `0016_attack_targeting.sql` | Adds `bn.attack_targeting` (per-source `(bias_type, position)` enable flags, FK to `bn.sources`) and its audit log `bn.attack_targeting_log`. |
| `0017` | `0017_schedule_backfill_cursor.sql` | Adds `bn.schedule_backfill_cursor`, the retroactive scheduler's per-axis resume cursor (renamed by `0027`). |
| `0018` | `0018_analysis_nonce.sql` | Adds `bn.analysis_nonce` and the `bn.pending_analysis` work-queue — the D1 nonce writeback. **Both dropped by `0039`.** |
| `0019` | `0019_unify_sweep_attempts.sql` | Unifies the sweep result ledger into `bn.attempts`: adds `winning_offset` + cumulative `reductions`, repurposes `wall_time_us` to cumulative, and **drops** `bn.sweep_attempts` (`bn.sweeps` / `bn.sweep_jobs` stay for now — later dropped by `0028`). All attack results then landed in `bn.attempts` for per-source compute accounting — until `0043` dropped `bn.attempts` and the per-attempt store moved wholesale to the ClickHouse `bn.attempts_ledger`. |
| `0020` | `0020_analysis_bias.sql` | Adds `bn.analysis_bias` (per-key derived bias class + observed size) and `bn.analysis_signature_bias` (per-recovery-signature biased/orientation flags) — the D2 bias-classification writeback. **Both dropped by `0039`** (the writeback path is retired). |
| `0021` | `0021_analysis_correlation.sql` | Adds `bn.analysis_correlation` (per-(signature, target, orientation) correlation leads) and `bn.analysis_correlation_key` (per-key run marker / staleness anchor) — the D3 correlation-leads writeback. **Both dropped by `0039`.** |
| `0022` | `0022_outbox_window_plan.sql` | Adds the nullable `bn.attack_outbox.window_end_seqs BIGINT[]` — the live slide-window plan (B1). `NULL` = a legacy oldest-N row; non-NULL encodes each trailing slide window by its ending signature's absolute `ingest_seq`. The whole `bn.attack_outbox` table is later dropped by `0036`. |
| `0023` | `0023_nonce_is_hash.sql` | Widens the recovery-cause / key-status `CHECK`s for the nonce-is-hash (`k == h`) break. |
| `0024` | `0024_source_stats.sql` | Adds `bn.source_stats`, the per-source volume rollup read by the Lab-screen dashboard. |
| `0025` | `0025_targeting_window_plan.sql` | Adds `window_budget` / `window_stride` to `bn.attack_targeting` and its log for windowed targeting (`window_budget` is dropped by `0026`). |
| `0026` | `0026_targeting_window_mode.sql` | Replaces the window budget with `window_mode` (`none` / `step` / `tile` / `slide`) on `bn.attack_targeting` and its log; `window_stride` is set only for `step` (≥ 2), and an enabled row must carry a mode. |
| `0027` | `0027_schedule_cursor_rename.sql` | Renames `bn.schedule_backfill_cursor` → `bn.schedule_cursor` for the renamed `bn schedule` retroactive scheduler. |
| `0028` | `0028_drop_sweeps.sql` | **Drops** the `bn.sweeps` / `bn.sweep_jobs` run registry — the `sweep` command is deleted and imperative windowing folds into `bn experiment --window-mode`; windowed results already accumulate in `bn.attempts` (dropped by `0043`; now the ClickHouse `bn.attempts_ledger`). |
| `0029` | `0029_signatures_key_source_seq_idx.sql` | Adds `idx_signatures_key_source_seq` on `bn.signatures (key_id, source, ingest_seq)`. |
| `0030` | `0030_attack_outbox_shard_idx.sql` | Adds `idx_attack_outbox_shard` (dropped with `bn.attack_outbox` by `0036`). |
| `0031` | `0031_attack_outbox_autovacuum.sql` | Tunes `bn.attack_outbox` autovacuum (scale factor 0, threshold 1000, no cost delay); dropped with the table by `0036`. |
| `0032` | `0032_pending_schedule.sql` | Adds `bn.pending_schedule`, the deduped live-scheduling work-queue (PK `(key_id, source)`). |
| `0033` | `0033_pending_schedule_shard_idx.sql` | Adds `idx_pending_schedule_shard` for the dispatcher's sharded claim. |
| `0034` | `0034_dispatch_lease_cursor.sql` | Stage-2 dispatch storage: adds the `claimed_at` / `claim_id` lease columns to `bn.pending_schedule` and the `bn.keys.dispatched_through_seq` keyset cursor the `bn schedule-dispatch` worker claims and advances against. |
| `0035` | `0035_signatures_key_seq_idx.sql` | Adds `idx_signatures_key_seq` on `bn.signatures (key_id, ingest_seq)` for the dispatcher's `@pooled` keyset band fetch. |
| `0036` | `0036_drop_attack_outbox.sql` | **Drops** `bn.attack_outbox` — Stage 2 retired the transactional outbox; the `bn schedule-dispatch` worker now claims `bn.pending_schedule` axes and publishes to `attack.scheduled` directly, embedding the signature snapshot in memory. |
| `0037` | `0037_drop_pending_jobs.sql` | **Drops** `bn.pending_jobs` — the in-flight-job registry is retired; `bn experiment status` now derives its in-flight count cross-store from the attempts record. |
| `0038` | `0038_key_break_class.sql` | Adds `bn.key_break_class` — the per-`(pubkey, source, class)` recovery **profile** (a recovered key accumulates every class that broke it) + the `replay` reproduction blob. The **additive** half: it CREATEs the table and backfills it from `bn.recoveries` (class = `recovery_cause`), leaving `bn.recoveries` + the per-cause `bn.keys.status` intact so the tree stays green while `analyze`/Flask prove out. |
| `0039` | `0039_drop_analysis.sql` | **Drops** the live analysis-writeback surface — `bn.analysis_nonce`, `bn.analysis_bias`, `bn.analysis_signature_bias`, `bn.analysis_correlation`, `bn.analysis_correlation_key`, and the `bn.pending_analysis` work-queue. The read side is now the on-demand `analyze` → SQLite → Flask path (the Rust D1 / Python D2/D3 workers and the Go dashboard are all deleted). |
| `0040` | `0040_drop_recoveries_collapse_status.sql` | **Drops** `bn.recoveries` (fully subsumed — the winning `(r, msg_hash)` set is in `bn.key_break_class.replay`, the cause in `.class`, `d` in `bn.keys.recovered_private_key`) and **collapses** `bn.keys.status` to `ACTIVE=1` / `BROKEN=2`, tightening `keys_status_chk` to `IN (1, 2)`; the per-cause meaning moves wholesale to `bn.key_break_class.class`. The status `UPDATE` is `idx_keys_recovered`-bounded to the rare `status > 1` rows. |
| `0041` | `0041_registry_state.sql` | Adds `bn.registry_state` — the singleton crash-repair marker `{needs_rebuild, running, host_boot_id}` for the embedded RocksDB nonce registry. Seeded `needs_rebuild = TRUE`, so **every** deployment's first ingest boot after this migration rebuilds the registry from `bn.signatures` before it consumes anything. The rebuild is owed until it completes. It is owed again after a torn purge, an interrupted rebuild, or a boot that finds a session still `running` under a **different `host_boot_id`** — i.e. a HOST crash. A process death (SIGKILL, OOM, `--force-recreate`) does **not** qualify: the WAL reached the OS page cache and RocksDB replays it on `Open`. Nothing sets the flag at crash time; the obligation is derived at boot. |
| `0042` | `0042_drop_nonce_seen.sql` | **Drops** `bn.nonce_seen` and its 128 partitions — the Postgres `(curve, r)` registry replaced by the embedded RocksDB LSM (~200 GB reclaimed). Its `Down` recreates the parent and all 128 partitions **empty**: a `DROP` is not reversible, and the table stopped being maintained at the RocksDB cutover, so restoring its rows would assert a registry state that was never true. |
| `0043` | `0043_drop_attempts.sql` | **Drops** `bn.attempts` — all 64 hash partitions, the natural PK, both partial indexes (`idx_attempts_success` / `idx_attempts_error`), and every `CHECK` in one `DROP TABLE`. The per-attempt store moves wholesale to the ClickHouse `bn.attempts_ledger`, which now holds **every** outcome (SUCCESS included); Postgres keeps only the authoritative break (`bn.keys` + `bn.key_break_class`). `bn.attempts` had no remaining reader or writer once SUCCESS moved to the ledger. Its `Down` recreates the table + partitions + indexes **empty** — a `DROP` is irreversible. Trips the boot schema-guard: rebuild + recreate **all** controller services around this migration ([prod-migration-deploy-schema-guard](runbook.md)). |
| `0044` | `0044_pending_schedule_autovacuum.sql` | Tunes `bn.pending_schedule` autovacuum (scale factor 0, threshold 1000, no cost delay) and sets `fillfactor = 70`. |
| `0045` | `0045_key_break_class_qx_qy.sql` | Widens `key_break_class_class_chk` to `1..8` for the `k == qx` / `k == qy` classes. |
| `0046` | `0046_reuse_members_pubkey_covering_idx.sql` | Replaces `idx_nonce_reuse_members_pubkey` with a covering `(pubkey, curve, r)` index. |
| `0047` | `0047_cross_key_member.sql` | Adds `bn.cross_key_member` (PK `(pubkey, curve, r)`) and bootstraps it from the existing reuse graph. |
| `0048` | `0048_drop_registry_seed.sql` | Drops `bn.registry_seed`, the small-nonce self-seed marker (its only populator, brainpool, is deprecated). |
| `0049` | `0049_reuse_solver_state.sql` | Adds `bn.reuse_solver_state`, the background reuse solver's durable stuck-state. |
| `0050` | `0050_signatures_analyze_tuning.sql` | `NO TRANSACTION`. Lowers every `bn.signatures` column's statistics target to 10 and sets each partition's `autovacuum_analyze_scale_factor = 0.4` / `autovacuum_analyze_threshold = 50000`, committing per partition. |
| `0051` | `0051_dispatch_vacuum_truncate_off.sql` | `NO TRANSACTION`. Sets `vacuum_truncate = off` (table and TOAST) on `bn.pending_schedule` and every `bn.keys` partition. |
| `0052` | `0052_schedule_coverage.sql` | Adds `bn.schedule_coverage`, `bn schedule`'s per-`(curve, algo, source, class, window_mode)` coverage watermark (`last_key_id`). |
| `0053` | `0053_key_break_class_small_privatekey.sql` | Widens `key_break_class_class_chk` to `1..9` for the small-private-key class. |
| `0054` | `0054_overlapping_tiling_window_modes.sql` | Admits the `tile2` / `tilehalf` window modes in `bn.attack_targeting` and `bn.schedule_coverage`. |

## ClickHouse — hand-rolled migrator

`bn migrate-ch {up,down,status}` applies the embedded ClickHouse migrations at
`deploy/migrations/clickhouse/` — the attempts ledger store.

```bash
bn migrate-ch up      # apply all pending ClickHouse migrations
bn migrate-ch down    # roll back the most recent one
bn migrate-ch status  # applied vs. pending
```

goose is Postgres-only, so this is a **small hand-rolled loop**. clickhouse-go's
`database/sql` driver runs one statement per `Exec`, so the loop splits each
`.sql` file on `;` and executes the statements in order (migration comments must
therefore not contain a `;`). Files use the paired `NNNN_name.{up,down}.sql`
convention and are applied in version order. Applied versions are tracked in
`default.schema_migrations` — deliberately in the `default` database, **not** `bn`,
so a `down` that drops the `bn` database does not wipe the version log. `up` skips
any already-recorded version.

| Version | File | Change |
|---|---|---|
| `0001` | `0001_attempts_ledger` | Creates the `bn` database and the `bn.attempts_ledger` `AggregatingMergeTree` — the write-mostly FAILURE/ERROR attempts moved out of Postgres (schema in [Database](database.md)). It later became the **single complete** attempt store — every outcome, SUCCESS included (same DDL: `outcome = min(Int8)` now gives SUCCESS(1) precedence). |
| `0002` | `0002_backfill_marker` | Creates the reclaim markers `bn.attempts_backfill_baseline` and `bn.attempts_backfill_status` — the per-source baseline + `completed` sentinel that made the forward-first historical reclaim's `promote` exactly-once. **Dropped by `0003`** — the cutover tooling is retired. |
| `0003` | `0003_drop_backfill_marker` | **Drops** the reclaim markers `bn.attempts_backfill_baseline` / `bn.attempts_backfill_status`. The forward-first reclaim is retired — the PG→CH cutover is complete, `bn.attempts` is dropped, and the ledger is the single complete attempt store — so the baseline + `completed` sentinel have no reader and the Go tooling that used them (`internal/attemptsmigrate`, chstore backfill/migrate) is deleted. `bn.attempts_ledger` itself is unchanged. |

### Historical: `bn migrate-attempts-to-ch` (removed)

The one-shot `bn migrate-attempts-to-ch` (not a versioned migration) backfilled
the pre-split FAILURE/ERROR bulk of the historical Postgres `bn.attempts` into the
ClickHouse ledger and rebuilt `bn.attempts` SUCCESS-only at the cutover,
in four operator-sequenced phases (`export | validate | promote | rebuild`). The
command, its `internal/attemptsmigrate` package, and the ClickHouse reclaim marker
tables (dropped by CH migration `0003`) are **deleted**:
the cutover is
complete, `bn.attempts` is dropped (PG migration `0043`), and the ledger is the
single complete attempt store, so the tooling has no remaining purpose. Running it
now errors `unknown command`.

## Recovering from a half-applied state

`up` is idempotent: a version already recorded is skipped, so re-running `up`
after a partial failure resumes from the first unrecorded version. Each
migration runs in goose's transaction, so a failed one leaves no partial DDL — except
`0050` and `0051`, which are `NO TRANSACTION` and commit partition by partition; both only
make idempotent `ALTER`s, so re-running `up` finishes them.
