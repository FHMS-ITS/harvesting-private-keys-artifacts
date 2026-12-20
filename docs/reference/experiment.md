# Experiments (`bn experiment`)

`bn experiment` is the imperative, on-demand counterpart to the automatic
threshold-crossing scheduler: you name the attack cells and a population, fire
them now, and read back per-cell results — then iterate. It bypasses the
watermark/collapse frontier but reuses the rest of the production lane (worker →
result-handler), so discoveries land in the normal `bn.keys` + the ClickHouse
`bn.attempts_ledger` and are never re-run. It embeds each job's signature snapshot and **direct-publishes to
`attack.scheduled`** — the same producer path `bn schedule` uses (no
`bn.attack_outbox`, no relay).

It reads the same formula config as the ingest worker (`--attack-params-config` /
`BN_ATTACK_PARAMS_CONFIG`), connects to Postgres (`--pg-url` / `BN_PG_URL`) and to the
ClickHouse attempts ledger (`--ch-url` / `BN_CH_URL`, read for dedup and `status`), and
publishes over RabbitMQ (`--amqp-url` / `BN_AMQP_URL`, **required unless
`--dry-run`**). A worker fleet must be running to consume the jobs it publishes.

## `bn experiment run`

Dispatches a campaign of operator-chosen cells against the matching ACTIVE keys.

**Population** (required, explicit): `--source` (a registered `bn.sources` name,
or `@pooled` for the cross-source scope), `--curve`, `--algo`. Auto-filtered to
`status = ACTIVE` keys with enough signatures to feed each cell. Narrow it with
`--limit N` (first N keys — a quick probe) or repeated `--pubkey <hex>`.

**Attack cells** (one `(type, position)` class per run):

- `--type zero|common`, `--position prefix|suffix|offset`.
- For `--position offset`: `--offset N` (repeatable, explicit) **xor**
  `--offset-step S` (sweep `S, 2S, … < nbits`). `--offset-step 128` on a 256-bit
  curve yields the single centred window ("only the middle"); shrink the step to
  widen the sweep.
- `--bias N` or `--bias N..M` (a closed range, expanded per integer).
- Count — exactly one of:
    - `--count N` / `--count N..M` — fire at the named count(s); or
    - `--at-breakover` — derive the count per bias from the overhead law. The
      constant defaults to the config's resolved value; `--bias-loss F` overrides
      it (this is how you probe a re-fit of the recovery wall). Each bias gets its
      own count — a ladder.
- `--reduction flatter|lll|bkz` + `--reduction-params <json>` override the
  config-resolved reduction (both or neither).
- `--window-mode none|step|tile|slide|tile2|tilehalf` (`--stride S` required iff
  `step`, `S ≥ 2`) expands each named cell into signature windows instead of the
  single oldest-N job. `none` (the default) is today's oldest-N bundled behavior;
  `step` attacks every `S`-th window, `tile` disjoint non-overlapping `N`-windows,
  `slide` every window, `tile2` the base tiling plus the half-offset tiling, and
  `tilehalf` the half-offset tiling only.
  This is the
  imperative windowed re-attack of an off-policy named cell that the deleted
  `sweep` command used to offer — folded here so there are two dispatch surfaces,
  not three.

The orientation flags (`centering`, `reconcile_orientation`, `eliminate_alpha`,
`normalized`) are **derived**, never set by hand — the command uses the same
derivations as the scheduler.

**Dedup.** On the `none` (oldest-N) path, before dispatch every cell already in
the ClickHouse `bn.attempts_ledger` for a key (any outcome — the ledger now holds
every outcome) is
skipped, so re-running with a finer
`--offset-step` only fires the *new* windows. The windowed paths
(`step`/`tile`/`slide`/`tile2`/`tilehalf`) deliberately **do not** dedup — they are an off-policy
*re-attack* (a cell whose oldest-N already failed is exactly what you widen to
sliding windows), and their results fold cumulatively into the same ledger
cell. Both paths skip broken keys and cells whose count exceeds a key's
signature count; cells dropped by geometry, the pole (`bias_loss ≥ bias`), or the
signature budget are reported, not silently truncated.

**Other flags:** `--name` (campaign label; a unique one is generated when
omitted — names must be unique), `--rate` (jobs/sec; 0 = unbounded),
`--dry-run` (print the plan — population, cells, dedup — without writing
anything), `--watch` (poll until the campaign drains).

## `bn experiment status <name> [--watch]`

The feedback half: per-cell success/failure/error tally, the recovered keys
(pubkey + private key), and how many jobs are still in flight. The in-flight
count is the dispatched-job count minus the jobs the ClickHouse
`bn.attempts_ledger` has already resulted (`chstore.ResultedJobIDs`); it reads
the ledger alone. Per-campaign recovered-key attribution is therefore
**best-effort** — the only surviving job_id↔break link is the ledger's
`anyLast(job_id)`, so a cell later re-touched by another campaign can drop the
earlier campaign's attribution.
The authoritative distinct recovered-key total is `bn.keys`, unaffected. `--watch`
polls until the campaign drains (or `--watch-timeout`).

## `bn experiment list`

Every campaign, newest first, with its dispatched-job count.

## Worked example — the iterative loop

```bash
# 1. Common-offset, the middle window only, count from the formula, a 200-key probe.
bn experiment run --source bitcoin --curve secp256k1 --algo ecdsa \
  --type common --position offset --offset-step 128 --bias 12 --at-breakover \
  --limit 200 --name btc-mid --watch

# 2. See what it found (also: bn experiment status btc-mid).
#    Widen to every 4th window — dedup skips the offset-128 cells already run.
bn experiment run --source bitcoin --curve secp256k1 --algo ecdsa \
  --type common --position offset --offset-step 4 --bias 12 --at-breakover \
  --name btc-wide

# 3. Load another source (backfill, as usual), then attack it the same way.
bn experiment run --source eth-mainnet --curve secp256k1 --algo ecdsa \
  --type common --position offset --offset-step 4 --bias 10..14 --at-breakover \
  --name eth-wide
```

Loading sources is unchanged — `register-source` + `backfill` as in the
[operator runbook](runbook.md). `bn experiment` only dispatches attacks against
already-ingested keys.

## Relationship to the automatic scheduler

The experiment `none` path and the always-on scheduler both skip a cell already
in the ClickHouse `bn.attempts_ledger`, so a manual oldest-N campaign and the
scheduler do not redo each other's work; the windowed experiment paths deliberately re-attack
(see **Dedup** above). A manual `--at-breakover` run at the config's constants
fires at the same count the scheduler would, so it pre-empts that cell; an
explicit `--count` or an
overridden `--bias-loss` is a deliberately distinct attempt (the count is part
of the cell identity). Pooled (`@pooled`) campaigns are restricted to `offset`
positions — the pooled orientation is per-key, which end-position cells depend
on.
