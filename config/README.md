# Attack-params

The ECDSA / Schnorr / EdDSA biased-nonce attack-params are not materialized
database rows. The closed-form overhead law

```
count = max(class_floor, ceil(nbits / (bias_size − bias_loss)) + c)   (c = 1 for common, 0 for zero)
```

is computed **directly in the Go scheduler** from a small config — there is no
dense grid, no `gen-params`, no seed step for the production (formula) path. The
scheduler picks one of three sources globally (config, tuned, or off), set on both
`bn ingest-worker` and `bn schedule-dispatch` via `--attack-params-source` /
`BN_ATTACK_PARAMS_SOURCE` (required; the compose stack sets `config`):

| source | what the scheduler reads | how |
| --- | --- | --- |
| `config` (default production path) | [`attack-params.json`](attack-params.json) — the formula constants | `--attack-params-config` / `BN_ATTACK_PARAMS_CONFIG` |
| `tuned` (deprecated) | seeded `bn.attack_params` rows (the empirical frontier) | `bn seed-attack-params` |
| `off` | nothing — auto-scheduling is disabled (ingest + reuse recovery still run; no attack jobs) | needs no config file or seeded rows; for running experiments in peace |

The resolved params ride the `AttackJob` message inline (the worker is fetchless),
and the attempt records are self-describing — the bias columns ride each ClickHouse
ledger row (`bn.attempts_ledger`) and a break's `bn.key_break_class.replay` blob —
so no `attack_params` row needs to exist for the formula path.

## The config schema

`attack-params.json` is a **declarative per-(curve, algo, bias-class) selection**.
There is no `defaults` block, no sparse-`overrides` inheritance, and no version
tag — the previous `{defaults + per-curve overrides}` schema with three
algo-agnostic `bias_loss` buckets (end-raw / end-normalized / offset) is gone. The
loader (`internal/params/config.go`) rejects unknown keys, so a stale
defaults/overrides file fails loud rather than silently doing nothing.

The shape is:

```json
{
  "curves": {
    "<CURVE>": {
      "reduction": "bkz",
      "reduction_params": { "block_size": 20 },
      "algos": {
        "<ALGO>": {
          "end": {
            "<class>": { "bias_loss": 0.88, "min_bias": 6 }
          },
          "offset": { "step": 8, "zero": { … }, "common": { … } }
        }
      }
    }
  }
}
```

**Presence schedules a cell; absence silently opts it out** — there is no guessed
default for an omitted (curve, algo, class). The per-(curve, algo, class)
granularity lets the config carry each cell's own calibrated constants rather than
a conservative per-bucket maximum.

- **Per-curve fields.** `reduction` and `reduction_params`
  live once per curve (they do not vary by algo). `nbits` is **derived** from the
  curve, never written; the orientation flags (`centering`,
  `reconcile_orientation`) and `eliminate_alpha` are derived,
  not config fields.
- **`algos`.** Each algo lists exactly the cells to schedule. The curve↔algo
  pairing is validated: an Edwards curve admits only `EDDSA`; a
  short-Weierstrass curve only `ECDSA` / `SCHNORR`. A mismatched pair fails loud.
- **`end`.** The end (standard-HNP, prefix/suffix) classes. The closed key
  vocabulary is `zero_prefix`, `zero_suffix`, `common_prefix`, `common_suffix`,
  and the two zero-normalized variants `zero_prefix_normalized`,
  `zero_suffix_normalized` (normalized is valid only for a zero prefix/suffix). A key outside this set is a typo and fails loud. **EdDSA blocks omit
  every `*_normalized` class** — EdDSA is raw-only; a normalized class
  under an EdDSA algo is rejected.
- **`offset`.** The interior (EHNP) window grid: a shared `step` plus the
  optional `zero` / `common` per-bias-type entries. **There is no `excluded`
  flag — absence is the exclusion.** Omit the whole `offset` block (or just
  `zero` / just `common`) to not schedule interior windows. Offset cells are
  raw-only.
- **Each cell leaf** carries its own `bias_loss` and `min_bias`; both are
  required (an omitted `bias_loss` would otherwise be an indistinguishable `0.0`)
  and the loader fails loud if either is missing.

`internal/params` loads and validates `attack-params.json` at `bn ingest-worker` and
`bn schedule-dispatch` startup, fail-loud per present cell: unknown curve/algo/reduction,
a `bkz` `reduction_params` without a positive-integer `block_size`, an illegal
curve↔algo pairing, a typo'd or normalized-under-EdDSA class key, an offset
`step ≤ 0`, `bias_loss` outside `[0, min_bias)` (the pole), `min_bias < 4` (the
recovery floor), and `CAP > nbits` (the smallest swept bias must still recover within
the curve's signature budget).

## Calibrating the constants

`attack-params.json`'s `bias_loss` values are calibrated empirically, not guessed:
`tools calibrate` runs the production attack against planted bundles and inverts
the count formula to each cell's `bias_loss`. It replaced the former
`tools tune` + `tools fit-losses`.

Because the new config is **per (curve, algo, bias-class)**, fill it from the
calibrator's full **per-cell JSONL** (`--out`), not the 3-bucket stderr summary.
The stderr summary's three buckets (`end-raw` / `end-normalized` / `offset`) are a
conservative per-bucket *upper bound* — the max over every cell in the bucket —
suitable for the old algo-agnostic schema but coarser than the new config can
hold. Read each JSONL record's `(curve, algo, bias_type, bias_position,
normalized, bias_loss)` and set the matching `end.<class>` / `offset.{zero,common}`
cell. (A future change may make `calibrate` print a paste-ready per-class summary;
for now, the JSONL is the source.)

To change a constant or floor, edit `attack-params.json` (config mode picks it up
when `bn-ingest-worker` and `bn-schedule-dispatch` next start — no regen, no seed) and
**restart both**.

To recalibrate every cell in one run, use
[`scripts/attack-params/calibration/calibrate_all.py`](../scripts/attack-params/calibration/calibrate_all.py)
(see the runbook).

## Tuned mode (deprecated)

To run the scheduler against measured rows instead of the formula, seed the tuner
output and select `tuned`. Its data producer (`tools tune`) is **retired**, so
there is no supported way to generate fresh tuned seed data; the mode reads
whatever `bn.attack_params` frontier was last seeded. **Config mode is
production.**

```bash
pixi run cargo build --release --manifest-path rust/Cargo.toml --bin tools
pixi run go run ./cmd/bn seed-attack-params --from /tmp/tuned --pg-url "$BN_PG_URL"
# then run the ingest worker with BN_ATTACK_PARAMS_SOURCE=tuned
```

## Scope & exclusions

Scope is declared cell-by-cell — the config schedules exactly what it lists:

- **Curves × algos:** every (curve, algo) block present in `attack-params.json`,
  within the legal pairing (Edwards → EdDSA; Weierstrass → ECDSA/SCHNORR).
- **Classes:** the `end.<class>` keys present, plus the `offset.{zero,common}`
  entries present. An omitted class / curve / algo is simply not scheduled.
- **Orientation:** raw + the `*_normalized` variants for a zero prefix/suffix;
  common and offset are raw-only.
- **Min-bias floors** are per cell — the calibrated lowest recovered bias for that
  (curve, algo, class). Large curves need a higher floor; interior (offset)
  windows on the >256-bit curves are typically infeasible under bkz-20 and are
  excluded simply by omitting the `offset` block.
