# Pipeline verification — `bn verify-pipeline`

The pipeline-verification suite is a one-shot, operator-driven check
run against a live controller stack **before** flipping it into
production. It drives a curated corpus of `VerifyCase` records
through the full pipeline (api → ingest-worker → schedule-dispatch →
attack-worker → result-handler), polls Postgres (and, for unbiased
controls, the ClickHouse attempts ledger) until each case is settled,
and reports per-case PASS / FAIL / ERROR.

It is not a smoke test (no ongoing probe) and not a CI gate.
Per-component integration tests under `internal/*/...*_test.go`
and `rust/crates/worker/tests/worker_run.rs` verify each piece in
isolation; this suite verifies the wiring **and** the attack-params
config against bundles every reasonable configuration should recover.

## When to run it

After bringing up a fresh controller stack and at least one worker:

```
bn migrate up && bn migrate-ch up
bn register-source --name verify-pipeline-synth --no-normalized \
    --description "verify-pipeline synthetic corpus"
# Auto-scheduling is off per source until enabled.
bn target enable --source verify-pipeline-synth --type zero,common \
    --position prefix,suffix,offset --window-mode none
docker compose --profile controller up -d
docker compose --profile worker up -d --scale attack-worker=1
bn verify-pipeline --corpus internal/verify/corpus/testdata/synth \
    --case-manifest internal/verify/corpus/testdata/config-mode.manifest.json \
    --attack-params-config config/attack-params.json \
    --api-addr localhost:50051
# inspect summary; on green:
bn purge --apply
# now start production ingest.
```

Without `bn target enable` no attack is ever scheduled and the cases
poll forever. Purge between sessions: a re-run without `bn purge` reads
the negative controls' ledger cells and watermark of the previous run,
so their check proves nothing about the new one. The NDSS'27 artifact (E5) runs
exactly this in a laptop-sized compose stack: `artifact/run.sh E5`.

!!! warning "Cold-start source cache: re-run if the first attempt errors every case"
    The runner registers `verify-pipeline-synth` in `bn.sources`, then
    immediately submits the whole corpus. `bn api` validates the source
    against an in-memory cache (periodic refresh, default 30s, plus a
    refresh-on-miss throttled to 2s). On a freshly-started stack the
    whole burst can land inside that throttle window before the cache
    sees the just-registered source, so **every case fails with
    `source "verify-pipeline-synth" is not registered`**. This is a
    cold-start race, not a pipeline fault: re-run `bn verify-pipeline`
    (or wait one refresh interval / restart `bn-api`, which warms the
    cache from PG at startup). A warm cache resolves the source
    immediately.

## Invocation

```bash
bn verify-pipeline \
    --corpus internal/verify/corpus/testdata/synth \
    [--corpus <operator-owned-legacy-corpus-dir>] \
    --api-addr localhost:50051 \
    --attack-params-config config/attack-params.json \
    [--case-manifest internal/verify/corpus/testdata/config-mode.manifest.json] \
    [--case-id <id> ...] \
    [--concurrency 8] \
    [--poll-interval-ms 200] \
    [--report-json report.json]
```

`--corpus` may be passed multiple times. The union of every JSONL
file under each directory is the corpus; duplicate ids across corpora
abort the run before any case is submitted. `--case-manifest` then
excludes the cases the configuration cannot complete, and `--case-id`
narrows the selection further (e.g. a smoke run).

The runner does **not** impose a global deadline. A case stuck in
the pipeline polls Postgres forever; use Ctrl-C to abort. Exit code
is non-zero iff one or more cases FAIL or ERROR.

### Flags

| Flag | Required | Default | Description |
|---|---|---|---|
| `--corpus <dir>` | yes (≥1) | — | Directory of `*.jsonl` VerifyCase files. Repeatable. |
| `--api-addr <addr>` | yes | env `BN_API_ADDR` | gRPC dial address of the running `bn api`. |
| `--pg-url <url>` | yes | env `BN_PG_URL` | PostgreSQL URL. |
| `--ch-url <url>` | yes | env `BN_CH_URL` | ClickHouse URL (attempts ledger). |
| `--attack-params-config <path>` | yes | — | The attack-params config the scheduler runs (config mode). |
| `--case-manifest <path>` | no | every case | Case manifest (see below). |
| `--case-id <id>` | no | — | Run only this case of the manifest selection. Repeatable; needs `--case-manifest`. |
| `--concurrency <N>` | no | 8 | Max in-flight cases. |
| `--poll-interval-ms <ms>` | no | 200 | Per-case poll cadence. |
| `--report-json <path>` | no | — | If set, write the full report (JSON) to this path. |

### What PASS means

- **BROKEN_\* expectation**: the row is BROKEN, the expected class is in
  `bn.key_break_class`, and `recovered_private_key` equals the planted
  key byte for byte.
- **ACTIVE expectation (negative control)**: the `(pubkey, source)` row
  holds the submitted signature count, `last_scheduled_signature_count`
  has caught up, the ledger cell set of `(pubkey, source)` equals the set
  `params.Feasible` gives for the bundle on `--attack-params-config`,
  every cell's `min(outcome)` is FAILURE, the row is still ACTIVE and no
  break class is recorded. A BROKEN row, an ERROR cell (with its
  message), a SUCCESS cell or a cell outside the set is a FAIL. A control
  for which Feasible gives no cell aborts the run before any submission,
  since its check would be vacuous.

### Case manifest

`internal/verify/corpus/testdata/config-mode.manifest.json`
(`bn.verify-case-manifest/v1`) lists the cases the config-mode scheduler
cannot complete, each with a reason (brainpool is not configured; Ed448 has
no offset block), and pins `expect_total`: a selection of another size, or
an excluded id missing from the corpus, aborts the run.

## Verification corpus

The corpus is a directory of `.jsonl` files, one
protojson-encoded `VerifyCase` per non-empty line. Schema:
`schemas/biased_nonces/v1/verify.proto`. Each case carries:

- a `Bundle` — what the runner submits.
- an `ExpectedOutcome` — the terminal `bn.keys.status`
  ([KeyState values](constants.md)) and, if applicable, the
  expected `recovered_private_key`.
- an `Origin` — `SYNTHESISED` (from `tools
  verify-corpus-gen`), `LEGACY_REPLAY` (operator-owned converter
  from legacy `results_*.jsonl`), or `HANDCRAFTED`.
- a `SubmissionPath` — `GRPC` (default) or `BACKFILL` (route via
  `bn backfill`'s scratch-msgpack path).
- freeform `tags` — surfaced verbatim in the JSON report.

### Synthesised corpus (`internal/verify/corpus/testdata/synth/`)

Generated by the Rust `tools verify-corpus-gen` subcommand
and committed alongside the code. Freshness is enforced by
`pixi run verify-corpus-check`, folded into `pixi run check`.

The committed corpus covers the rewrite's system envelope:

| File | Scenarios | Notes |
|---|---|---|
| `success.jsonl` | 80 | 7 ECDSA curves × 4 bias classes × 2 signature_counts + secp256k1 Schnorr × 4 × 2 + 2 EdDSA curves (Ed25519, Ed448) × 4 × 2. |
| `offset.jsonl` | 8 | Interior-bias (EHNP) cases, each zero- and common-offset: secp256k1 ECDSA **and** BIP340 Schnorr at offset 64 (bias_size 128), Ed25519 and Ed448 at offset 48 (bias_size 157 / 350); all count 8. |
| `failure.jsonl` | 10 | No-bias bundles per (curve, algo); the worker runs and rejects every candidate. |
| `dup_r.jsonl` | 9 | Two-signature same-`r` ECDSA bundles per curve, plus EdDSA dup-nonce (shared `R`) for Ed25519 and Ed448. Schnorr dup-r is not in the ingest worker. |
| `k_equal_d.jsonl` | 9 | Single-signature k==d bundles per ECDSA curve, plus Ed25519 and Ed448. |
| `nonce_is_hash.jsonl` | 9 | Single-signature k==h bundles (nonce == message digest) per ECDSA curve, plus Ed25519 and Ed448. |
| `backfill.jsonl` | 1 | Routes a secp256k1/ECDSA success through `bn backfill`. |
| `threshold_cross.jsonl` | 1 | secp256k1/ECDSA bundle that straddles the low- and high-N attack_params thresholds. |
| `k_equal_qx.jsonl`, `k_equal_qy.jsonl` | 7 + 7 | Single-signature k==Q.x / k==Q.y bundles per ECDSA curve. |

141 cases in all; the config-mode manifest selects 112.

Per-cell `(bias_size, signature_count)` is chosen so any reasonable
configuration trivially recovers — the cases double as a regression on the
attack-params config: a cell the config does not schedule surfaces as a fail at
run time because no attempt gets scheduled (the case manifest excludes the cells
config mode deliberately omits).

For the deprecated `tuned` mode only, a ready-to-use seed ships at `internal/seed/testdata/attack_params.verify-envelope.jsonl`:
one `flatter` row per Weierstrass envelope cell (the 7 ECDSA curves and
secp256k1 Schnorr, aligned with
`rust/crates/tools/src/verify_corpus/envelope.rs`), the 4 secp256k1
offset (EHNP) rows the `offset` scenario needs (ECDSA + Schnorr, zero- and
common-offset), and the EdDSA rows (Ed25519 + Ed448: 16 success cells plus
4 EHNP offset cells) — 88 rows in all. Seed it before a verify run
so every synth success case (ECDSA, Schnorr, and EdDSA, including the offset
cases) has a matching active `attack_params` row:

```bash
bn seed-attack-params --from internal/seed/testdata/attack_params.verify-envelope.jsonl
```

The committed `internal/seed/testdata/attack_params.example.jsonl` is a taxonomy-spanning
loader fixture (one or two cells per curve/algo/bias-class) — it is **not**
aligned to the synth envelope's specific cells and will leave most success
cases failing.

### Legacy corpus

The operator owns the conversion from `~/biased_nonces/results_*.jsonl`
to `VerifyCase` records (a small Python tool, outside the repo).
The converter emits the same protojson-on-JSONL format under any
directory the operator chooses; `bn verify-pipeline --corpus <dir>`
consumes them identically.

Each legacy success becomes one `Origin = LEGACY_REPLAY` case with
`ExpectedOutcome { terminal_state = BROKEN_HNP,
recovered_private_key = <legacy key> }`. Legacy failures are noisy
under different tuning and are intentionally not converted.

## Report

Per-case stdout lines:

```
[PASS] synth-success-secp256k1-ecdsa-zero-prefix-n4  expected=KEY_STATE_BROKEN_HNP actual=KEY_STATE_BROKEN  (1.234s)
[FAIL] synth-failure-secp256k1-ecdsa  expected=KEY_STATE_ACTIVE actual=KEY_STATE_ACTIVE  (4m2s)
       reason: ledger cell (type=1 pos=1 size=40 n=8 normalized=false) outcome ERROR: ...
[ERR ] legacy-replay-bitcoin-0042  expected=KEY_STATE_BROKEN_HNP actual=  (5s)
       error: submit gRPC: rpc error: code = Unavailable desc = ...
```

Followed by:

```
summary: total=81 pass=80 fail=1 error=0
```

With `--report-json <path>`, the runner also writes a structured
report carrying `Summary`, `CaseResult[]`, and the run's start/end
timestamps — per-case durations and outcomes for a downstream tool
(e.g. a paper-ready table generator).

## Source registration

The runner idempotently registers every distinct `bundle.source`
into `bn.sources` (`normalized=false`) before submitting. Synth bundles use
`verify-pipeline-synth`; legacy-imported bundles use whatever
`source` the operator's converter set (typically the legacy
`record.info.source` field).

## What this suite does NOT cover

- Long-running steady-state behaviour. The suite drives a finite
  corpus through the pipeline once; load testing or endurance is out
  of scope.
- Production-realistic ingest rates. Submission is bursty;
  per-case PG polling is slow on purpose.
- Network resilience — RabbitMQ reconnection is automatic (the self-healing
  `internal/amqp.Conn`, covered by its
  own real-broker tests) and gRPC retry is the caller's; neither is exercised here.
- Alerting / observability path — see [observability.md](observability.md).
