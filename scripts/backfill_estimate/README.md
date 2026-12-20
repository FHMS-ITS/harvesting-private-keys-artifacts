# Backfill core-hour estimator

A pre-backfill estimate of the fleet compute a legacy msgpack file implies, modelling
the **production config-mode scheduler faithfully**: a backfill jumps the per-source
watermark `0 → N` in one apply, so `Feasible(0, N)` fires the **collapsed breakover
frontier** for each pubkey — one representative per breakover rung (the smallest bias),
each scheduled at its own breakover. The headline is the fleet core-hours:

```
fleet_core_hours = Σ_N hist[N] · [ per_job_overhead(max_{cell ∈ Feasible(0,N)} signature_count)
                        + Σ_{cell ∈ Feasible(0,N)} W(N, cell) · t_full(cell) ] / 3600
```

`W(N, cell)` is the number of signature windows the targeting **window mode** schedules
for that cell: `1` for the default `none` (the oldest-N single window), and the other
modes multiply each cell by its window count — a backfill of a
targeting-enabled source emits, per cell, every window the live scheduler would. `W` uses
the key's true signature count `N`, never the `min(N, maxCAP)` feasible-set clamp, so the
highest-volume keys are not undercounted.

reported as the **intrinsic (uncontended) floor** when measured single-process
(`--jobs 1`), or a **contended lower bound** at the measured concurrency otherwise; the
controller plane is a separate measured-throughput bottleneck check (not core-hours).

## One command

`backfill_estimate` is the whole pipeline. Given the formula config and a msgpack, it
scans (Go `bn scan`), measures only the cells it has not cached (Rust `tools
measure-backfill-timing --cells`), and renders the estimate — caching the histogram and
every measured cell under `.estimator_cache/` so repeat runs (e.g. an offset sweep) are
near-free.

```
pixi run estimate \
  --config config/attack-params.json \
  --from FILE.msgpack --normalized true \
  --jobs 160 --reps 5 \
  --workers 1000 --ingest-rate 48000 --relay-rate 9000 --result-rate 21000
```

- **`--jobs 1`** measures the intrinsic uncontended floor (run idle, fleet down);
  **`--jobs N`** fans the measurement across N processes — far faster, but a CONTENDED
  lower bound (marked `parallel-contended-min-of-reps`). Default = the machine's CPUs.
- **`--set dotted.path=value`** (repeatable) overrides a config field, e.g. an
  offset-density sweep reusing the cache: `--set curves.SECP256K1.algos.ECDSA.offset.step=4`,
  `... step=8`, `... step=16`, or `--set curves.SECP256K1.algos.ECDSA.offset=null` to drop
  the interior windows.
- **curve/algo** are inferred from the msgpack filename (override with
  `--curve`/`--algo`); **`--normalized`** is required (Bitcoin is `true`).
- **`--window-mode`** `none`\|`step`\|`tile`\|`slide`\|`tile2`\|`tilehalf` (default `none`) is the targeting
  window plan applied to every fired cell, and **`--stride S`** (S ≥ 2, `step`
  only) its stride. `none` is the original oldest-N single-window model; the others
  multiply each cell's per-attempt cost by its window count. Under a non-none mode the
  per-job overhead and the controller relay-stage job count are still charged once per
  firing pubkey (a documented sub-2% lower bound; the report prints the `CAVEAT
  (windowing)`) — the per-attempt total, i.e. the headline, is fully windowed.
- **`--ingest-rate`/`--relay-rate`/`--result-rate`** are an all-or-none group feeding
  the secondary controller-plane bottleneck check (NOT the core-hour headline): pass
  all three measured throughputs to render it, or omit all three to skip it (a partial
  set fails loud — no guessed default for a missing rate). `--workers` stays required
  for the wall-clock line.
- **Binaries** are built incrementally on demand into the repo build dir (`./bn` via
  `go build`, `rust/target/release/tools` via `cargo build --release`) — a no-op when
  current, a rebuild when sources changed, so a prebuilt can never go stale on you.
  Override with `--bn-bin`/`--tools-bin` or `$BN_BIN`/`$BN_TOOLS_BIN` (taken verbatim;
  a non-executable path fails loud, never triggering a build).
- **`--latex`** renders the same estimate as booktabs `tabular` fragments — a summary
  table plus the by-class, heaviest-buckets, and controller-plane tables — instead of the
  plain-text report. No preamble (you `\input` them into a doc that loads `booktabs`);
  LaTeX-special characters are escaped and the caveats become `%` comments.
- **Bypasses:** `--histogram histogram.json` skips the scan; `--timing table.json` skips
  the measure/cache. Both are power-user escapes for a pre-made artifact.
- **Cache reset:** delete `.estimator_cache/` (it also fails loud on a schema bump).

The `pixi run estimate` task (default env) sets `PYTHONPATH` and the single-thread
`OPENBLAS_NUM_THREADS`/`OMP_NUM_THREADS` caps the measure phase needs, so there are no
env vars to remember; it forwards all args to the module and runs from any cwd. (The
estimator lives in the default env — there is no separate `backfill-estimate` env.)
No guessed defaults — a missing timing cell, or a partial controller-rate set, fails
loud.

The two sub-tools can also be run by hand — `bn scan ... --out histogram.json`
(distinct `(r,msg_hash)`) and `tools measure-backfill-timing ...` (resumable; `--shards`
sets the granularity; omit `--cells` for a full-curve table) — then fed via
`--histogram`/`--timing`. See [docs/reference/cli.md](../../docs/reference/cli.md).

To estimate over the **retained live dataset** (no msgpack), build the histogram from
`bn.keys.signature_count` with `bn scan-db --all --out-dir H/` (one scan → every
`(source,curve,algo)` triple) and feed each `H/<source>.<CURVE>.<ALGO>.json` via
`--histogram`. `measure-backfill-timing` now covers EdDSA (`--curve EDWARDS25519
--algo EDDSA`), so ed25519/ed448 sources are measured, not proxied.

## Cross-language parity (the anti-drift seam)

The three components share one cell coordinate, and the Python `Feasible` mirror
(`feasible.py`) is pinned to the production Go scheduler so it cannot silently diverge:

```
params.json ──► Go internal/params.Feasible
                     │ (bn feasible-dump emits per-case SHA-256 of the full coordinate)
                     ▼
            testdata/feasible-fixture.json  (committed golden; config_sha256-pinned)
                ╱                          ╲
   Rust measure::cells (golden test)   Python feasible.py (test_feasible_parity)
```

- `feasible-fixture-check` (in `pixi run check`) regenerates the fixture from the Go
  scheduler over the pinned `testdata/parity-params.json` and fails if it differs — so a
  `parity-params.json` or `Feasible` change that isn't mirrored fails the gate.
- Regenerate after such a change: `pixi run feasible-fixture`.

The window-count mirror (`window.py`) is pinned the same way: `bn`-free codegen
`cmd/window-fixture` emits `testdata/window-fixture.json` from `internal/window.Windows`,
`test_window` reproduces it, and `window-fixture-check` (in `pixi run check`) fails on any
drift. Regenerate after a `window.go` change: `pixi run window-fixture`.

## Layout

| file | role |
|------|------|
| `feasible.py` | the Go-scheduler mirror: formula + config resolve + `feasible()` + canonical-coordinate hashing |
| `window.py` | the `internal/window` mirror: `count_windows(mode, count, n, stride)` — per-cell window count for the `W(N, cell)` multiplier |
| `model.py` | timing-table load (fail-loud on a missing cell) + the Σ-over-N cost (windowed by `W`) + per-class/per-count breakdowns |
| `controller.py` | the measured-throughput bottleneck check (separate from core-hours) |
| `report.py` | renders the headline, breakdowns, wall-clock @ workers, bottleneck, and the contention / pooled caveats |
| `cli.py` / `__main__.py` | `python -m backfill_estimate` — the one-command orchestrator (scan → measure-misses → estimate) |
| `cache.py` | `.estimator_cache/`: per-cell SQLite (keyed by coordinate + reps + floor/contended basis) + histogram file cache |
| `overrides.py` | `--set dotted.path=value` merge, re-validated through the config loader |
| `runners.py` | on-demand incremental build of `bn`/`tools` (or `--*-bin`/`$*_BIN` override) + the scan/measure subprocess drivers |
| `progress.py` | the rich phased Scan/Measure/Estimate progress (lazy import; `--no-progress` to disable) |
| `testdata/feasible-fixture.json` | the committed Go golden (Feasible parity anchor) |
| `testdata/window-fixture.json` | the committed Go golden (window-count parity anchor) |
| `testdata/tiny-*.json` | a hand-computable scenario for the end-to-end model test |
