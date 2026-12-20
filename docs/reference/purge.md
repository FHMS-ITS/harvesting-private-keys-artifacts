# Pipeline reset — `bn purge`

`bn purge` clears every `bn.*` table in PostgreSQL,
the ClickHouse
`bn.attempts_ledger`,
the embedded `(curve, r)` nonce registry,
and drains the
three pipeline queues in RabbitMQ. It is the explicit
cleanup step between
[pipeline verification](verify-pipeline.md) and production start,
and the recovery path when a verify run aborts mid-flight and
leaves partial state behind.

Most tables are truncated outright. Two are handled in place so their
migration-installed rows survive: `bn.sources` keeps its `@`-prefix
sentinels, and the
`bn.registry_state` singleton is reset in
place rather than emptied — see
[Reset-in-place surfaces](#reset-in-place-surfaces) below.

It is destructive. Operators are responsible for verifying their
target.

## Invocation

```bash
# Dry-run — inspect what would be deleted:
bn purge \
    --pg-url   postgres://bn:bn@localhost:5432/bn \
    --ch-url   clickhouse://bn:bn@localhost:9000/bn \
    --amqp-url amqp://bn:bn@localhost:5672/ \
    --registry-dir /var/lib/bn/nonce-registry

# Actually delete, with interactive confirmation:
bn purge \
    --pg-url   postgres://bn:bn@localhost:5432/bn \
    --ch-url   clickhouse://bn:bn@localhost:9000/bn \
    --amqp-url amqp://bn:bn@localhost:5672/ \
    --registry-dir /var/lib/bn/nonce-registry \
    --apply
```

All three connection URLs are required (each accepts the `BN_PG_URL`,
`BN_CH_URL`, `BN_AMQP_URL` env vars as fallback). The `--ch-url` is needed to
truncate the ClickHouse `bn.attempts_ledger`. `--registry-dir` (or `BN_REGISTRY_DIR`)
is required too: it names the embedded nonce registry to clear, and a wrong path would
leave the real registry populated while reporting a clean slate. Run purge where that
directory is mounted (e.g. inside the `bn-migrate` container, which sets it).

### Dry-run output

The dry-run lists every surface, grouped by subsystem in canonical order
(counts illustrative):

```
purge target:
  PG  bn.keys                       = 12
  PG  bn.source_stats               = 3
  PG  bn.attack_params              = 8
  PG  bn.sources                    = 2
  PG  bn.pubkeys                    = 9
  PG  bn.signatures                 = 84
  CH  bn.attempts_ledger            = 12
  PG  bn.attack_targeting           = 4
  PG  bn.attack_targeting_log       = 11
  PG  bn.schedule_cursor            = 2
  PG  bn.schedule_coverage          = 6
  PG  bn.pending_schedule           = 41
  PG  bn.key_break_class            = 3
  PG  bn.experiments                = 0
  PG  bn.experiment_jobs            = 0
  REG (curve,r) nonce registry (est.) = 1048576
  PG  bn.registry_state             = 1
  PG  bn.nonce_reuse                = 0
  PG  bn.nonce_reuse_members        = 0
  PG  bn.pending_reuse              = 0
  PG  bn.cross_key_member           = 0
  PG  bn.reuse_solver_state         = 0
  AMQP sig.ingest                   = 0
  AMQP attack.scheduled             = 0
  AMQP attack.result                = 0
purge: dry-run (pass --apply to truncate)
```

`bn.registry_state` is a singleton marker (not a bulk table): it counts `1`
only while dirty — the registry state anything other than migration-fresh —
and `0` on a fresh or already-reset store. The count reflects whether there
is anything to reset, not a row tally.

The `(curve, r)` nonce registry is the embedded RocksDB store, not a
Postgres table, so its count is an **estimate**: an exact count
over an LSM means a full multi-level scan.

Every purgeable surface — each PG table and each pipeline queue — is
listed once in purge's surface registry (`internal/purge/purge.go`), and
both the count and the apply derive from that single list, so the dry-run
can never omit a table the apply clears (the failure mode that once left
the whole reuse/analysis/targeting table set uncounted). A guard test
(`TestRegistryCoversEveryLiveTable`)
asserts the registry exactly matches the live `bn.*` tables after
migrations, so a new migration's table cannot silently escape purge.

### Partial purge — `--only` / `--except`

By default purge clears every surface. Restrict it to a subset with
`--only` or `--except` (mutually exclusive), each a comma-separated list
of **surface tokens** — the table short-names shown in the dry-run (e.g.
`signatures`, `attack_targeting`, `nonce_registry`) and the queue names
(`sig.ingest`, `attack.scheduled`, `attack.result`) — or the group
aliases `pg` (all tables) and `queues` (all queues). An unknown or empty
token is rejected before any connection is opened.

```bash
# Clear just the dispatcher's feeder queue and the scheduled-attack queue:
bn purge --only pending_schedule,attack.scheduled --apply

# Clear every queue but leave Postgres intact:
bn purge --only queues --apply

# Clear everything except the signature corpus and the attempt ledger:
bn purge --except signatures,attempts_ledger --apply
```

The dry-run still counts **every** surface, marking the ones outside the
selection `(skip)` so a partial purge is explicit:

```
purge target:
  PG  bn.keys           = 12   (skip)
  ...
  PG  bn.pending_schedule = 41
  ...
  AMQP attack.scheduled = 3
  ...
```

### `--apply` flow

With `--apply`, the command:

1. Reads the same counts as the dry-run.
2. Prints `purge: continue? (y/N)` and reads one line from stdin.
3. Proceeds **only on** `y` or `yes` (case-insensitive). Any other
   answer aborts with `purge: aborted at confirmation prompt`.
4. Runs, for the selected surfaces (all of them by default), as one
   atomic PG transaction (statement order matters) then the queues:
   - One `TRUNCATE TABLE … RESTART IDENTITY CASCADE` statement over the
     selected truncate tables (`RESTART IDENTITY` resets serial
     identities such as `bn.pubkeys.key_id`; `CASCADE` is load-bearing
     because the `bn.*` schema carries foreign keys).
   - Then — if `sources` is selected — `DELETE FROM bn.sources WHERE
     source NOT LIKE '@%'` (preserving the `@pooled` sentinel). This runs
     *after* the truncate because `bn.attack_targeting` and
     `bn.schedule_coverage` reference `bn.sources` (its only inbound FKs); both are
     emptied by the truncate first, so the delete never trips a foreign key.
   - Then — if `registry_state` is selected — `UPDATE
     bn.registry_state SET needs_rebuild = TRUE, running = FALSE,
     host_boot_id = '' WHERE singleton` (reset in place). That is the
     migration-fresh state, and it forces the next ingest boot to rebuild
     the registry from `bn.signatures`.
   - Then the embedded nonce registry itself is cleared (`DeleteAll`).
     Both resets above run *before* it, and that ordering is load-bearing
     — see below.
   - `QueuePurge` on each selected queue.

If the **selected** surfaces are all at zero, `--apply` short-circuits
with `purge: nothing to delete (selected counts are zero)` — useful when
purge gets re-run after a successful purge.

### Reset-in-place surfaces

Two PG surfaces are not truncated, because a migration installs rows
that must survive a reset:

- **`bn.sources`** — cleared with `DELETE … WHERE source NOT LIKE '@%'`,
  so operator-registered sources go but the `@`-prefix sentinels (e.g.
  `@pooled`) stay. A `TRUNCATE` would drop them and require a migration
  re-run to reinstate.
- **`bn.registry_state`** — a *singleton marker* recording whether the
  embedded `(curve, r)` nonce registry owes a rebuild. Purge resets it to
  migration-fresh (a rebuild owed, no session running) rather than
  truncating it, for two coupled reasons: (1) `TRUNCATE` would remove the
  single PK row every `WHERE singleton` read depends on; (2) clearing the
  registry drops its `key_id`-bearing OWNER entries, so the marker **must**
  return to "rebuild owed" or the next ingest boot consumes against a store
  holding nothing instead of repairing it — every nonce a first sighting,
  all reuse detection lost with nothing failing loud. Migration `0041`
  states this as a requirement of the table.

Clearing the registry is itself required: leaving its `key_id`-bearing
observations across a purge would alias them onto freshly re-numbered
`bn.pubkeys` rows (`RESTART IDENTITY`) and manufacture false nonce-reuse
recoveries.

**The coupling is automatic, and it runs one way.** Selecting the registry
(`--only nonce_registry`) also resets `bn.registry_state`, even though the
selection did not name it — the two are one unit, and `--only`/`--except`
resolving them independently is exactly how a partial purge would produce
the state above. The reverse does **not** hold: `--only registry_state`
resets that singleton alone and leaves the registry populated.

That asymmetry is safe only because of where the real defence lives.
**`pgstore.TruncateNonceRegistry` records that a rebuild is OWED at the point
of the wipe** — it calls `RequireRegistryRebuild` *before* `DeleteAll`, so
every path that empties the store is covered, not just the purge selections
that happen to name the surface. That order is the crash-safe one: a crash
between the two leaves a rebuild owed over a still-populated registry, which
is merely redundant work, where the reverse leaves an emptied registry that
owes nothing — which nothing can recover from. The obligation is a
**boolean, not a watermark**: nothing computes how far back to
re-scan, because a partial bound that survived into the rebuild would
certify a corpus the registry no longer holds and the rebuild would skip
all of it.

## When to use it

| Situation | Action |
|---|---|
| Pre-production: verify ran green, ready to flip | `bn purge --apply` between verify and production ingest. |
| Pre-production: verify failed mid-run, want to retry | `bn purge --apply` after fixing the cause. |
| Production stack: anything | **Do not run.** This command does not check whether the target is live. |

## What it does NOT do

- Drop the `bn` schema itself. The migrations stay applied.
- Drop the `bn` database, queues, or any RabbitMQ exchanges /
  bindings.
- Truncate any non-`bn.*` tables. Only the `bn.*` Postgres tables
  listed above are affected.
- Pause incoming traffic. If the api / ingest-worker / schedule-dispatch
  are running, they will keep producing rows during the purge. Run
  it on a stopped pipeline.
