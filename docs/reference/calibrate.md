# Attack-params calibrator (`tools calibrate`)

The calibrator derives each `(curve, algo, bias class, normalized)` **cell**'s
overhead-law `bias_loss` constant
for the **config-mode** scheduler config
([`config/attack-params.json`](#output-and-summary)). It is a subcommand
of the Rust `tools` binary, so it drives the *same* `build_*_hnp → reduction →
solve` path the production worker uses — the calibrated value cannot drift from
production behaviour.

It **replaces** the former `tools tune` (a full `bias_size` sweep that searched
the recovering count at every bias) and `tools fit-losses` (a weighted-SSE fit of
`bias_loss` across the swept curve) with a single, explainable per-cell
measurement.

## How it works

A real source leaks a fixed number of bits per nonce (`bias_size`); the scheduler
needs to know *how many signatures must accumulate before that leak is
exploitable*, and the count formula
answers that from one calibrated constant per cell, `bias_loss` (the recovery
wall).

The calibrator fixes that constant by **a single anchor measurement at the cell's
smallest (hardest) bias `--min-bias`**:

1. At `--min-bias`, synthesise planted-key bundles and run the production attack,
   ascending the candidate signature count until the smallest count `C` that
   recovers **100%** of `--trials` of them.
2. Invert the count formula so it reproduces `C` at that bias:

   ```text
   count = ceil(nbits / (bias_size − bias_loss))   [+1 for a common bias]
     ⇒    bias_loss = min_bias − nbits / C_eff
          C_eff = C  (zero)  |  C − 1  (common, undoing the +1 differenced sample)
   ```

Only `bias_loss` is calibrated.

This fit is **exact at the recovery wall** — the formula passes through the
measured `(min_bias, C)` by construction — and **conservative for easier biases**:
a larger leak needs fewer signatures than the `1/(bias − loss)` model predicts
there, so the formula never under-provisions a cell above its anchor. Set
`--min-bias` to the floor you intend to schedule in `config/attack-params.json`;
the calibrated constant is correct at that wall and safe above it.

- **`normalized` is calibrated per cell, but only for a zero prefix/suffix cell.**
  `--normalized` synthesises the scheme's `±k` bundle — low_s for ECDSA, even-Y
  for BIP340 Schnorr — which the worker solves with `centering = false`, while
  `--no-normalized` (raw) converges on `centering = true`
  (for the
  `normalized`/`centering` vocabulary see the [glossary](../glossary.md)). The
  calibrator **rejects `--normalized` for common and for offset**: their recovery
  numbers do not depend on orientation (orientation is reconciled at attack time,
  not in the lattice geometry), so they are calibrated raw-only.
- **`eliminate_alpha` and the `reduction`** (+ its params) are explicit inputs —
  never guessed. `bias_loss` is **reduction-specific**, so `--reduction` and its
  parameter flags MUST match the production reduction the scheduler dispatches.
  Offset (EHNP) cells retain α by construction;
  `--eliminate-alpha` is forced `false` there. `centering` is **derived** per cell
  from `(bias_type, bias_position, normalized)`, not an input.
- **The success bar defaults to 100%** — every trial must recover (`--trials`
  planted bundles all recover). At the 100% bar a doomed count aborts on its
  **first** failing trial, so only the *winning* count runs all `--trials`
  reductions; that keeps `--trials 100` cheap. `--success-threshold N` relaxes the
  bar to `N`-of-`--trials` recoveries — an **exploration knob** for *how low a bias
  each reduction reaches* at a given recovery rate (e.g. `--success-threshold 90
  --trials 100` = a 90% bar). Production calibration keeps the default 100% bar:
  a `bias_loss` measured below 100% is a research figure, **not** a schedulable
  wall — the scheduler's count guarantee assumes full recovery.
- **Reproducible:** each cell is seeded deterministically from `(--seed, cell
  index, normalized)`, so a run is a pure function of its arguments.

## Failure handling

The calibrator is **fail-loud**. A cell is reported as a per-cell
error, and the run continues calibrating the rest, when either:

- its `--min-bias` does **not** reach 100% recovery within the curve's `nbits`
  signature budget (the bias is below this cell's recovery wall), or
- the inverted loss falls **outside `[0, min_bias)`** (at loss 0 the formula
  already over-schedules this bias — pick a smaller `--min-bias`).

After calibrating every selected cell, the command prints the list of failed
cells to stderr and **exits non-zero** with a `failed/total` summary. The
operator raises that cell's `--min-bias` and reruns. The output file (or stdout)
still carries every cell that *did* calibrate.

## Parallelism

The calibrator runs cells **sequentially in one process**: fplll's lattice
reductions are not thread-safe (BKZ segfaults and the `ZZ_mat` text parser races
under concurrent calls),
so no two reductions ever overlap. Parallelise across many cells by running
**separate invocations sliced by curve / bias-class** (each writing its own
`--out`) and concatenate the resulting JSONL. There is **no subprocess fan-out
and no `--jobs` flag** — that orchestration was retired together with `tools
tune`.

## Usage

Omit `--curve` to calibrate every curve the algo supports, and `--bias-class` to
calibrate all four end classes:

```bash
tools calibrate --algo ECDSA --curve SECP256K1 --bias-class zero-prefix \
  --min-bias 6 --reduction bkz --block-size 20 --no-normalized --out /tmp/loss.jsonl
```

`--normalized` is gated to a zero prefix/suffix cell (common and offset are
calibrated raw-only — see the flag table), so to calibrate the normalized variant
of a zero class, pass `--normalized` (alone, or with `--no-normalized` to emit
both). The `--curve` / `--algo` / `--bias-class` value strings are the canonical
enum names — see [constants](constants.md).

| Flag | Required | Meaning |
|---|---|---|
| `--algo` | yes | `ECDSA`, `SCHNORR` (BIP340 Schnorr, supported on every Weierstrass curve), or `EDDSA` (Ed25519 / Ed448). |
| `--curve` | no | Uppercase curve name (e.g. `SECP256K1`). Omit to calibrate every supported curve. |
| `--bias-class` | no | End (standard-HNP) classes `{zero,common}-{prefix,suffix}`, or interior (EHNP) classes `{zero,common}-offset` (which require `--offsets` or `--offset-steps`). Omit to calibrate all four end classes. |
| `--offsets` | offset only | Comma-separated interior bit offsets (e.g. `64,96,128`) for an offset class — one cell per offset. Mutually exclusive with `--offset-steps`. Rejected without an offset class. |
| `--offset-steps` | offset only | Auto-generate the interior offset grid (`N, 2N, …`) instead of listing `--offsets`. Mutually exclusive with `--offsets`; requires an offset class. |
| `--min-bias` | yes | The recovery-wall anchor: the smallest (hardest) `bias_size` to measure at. Set it to the floor you intend to schedule in `config/attack-params.json`. `bias_loss` is derived to reproduce the measured minimum recovering count at exactly this bias. Must be `1 ≤ N < nbits` for every selected curve. |
| `--reduction` | yes | `flatter` (optional `--rhf`), `lll` (`--delta`/`--eta`), or `bkz` (`--block-size`, optional `--max-loops`/`--precision`). `bias_loss` is reduction-specific, so this must match the production reduction. Param flags for the wrong reduction are rejected. |
| `--eliminate-alpha` | no | Default `true` for the end (prefix/suffix) classes (every production row requires it); `--eliminate-alpha false` to disable. Offset (EHNP) cells retain α by construction: the flag is forced `false` there, and an explicit `--eliminate-alpha true` with an offset class is rejected. |
| `--trials` | no | Planted bundles per candidate count (default `100`). The success bar defaults to 100% (see `--success-threshold`), so each must recover. |
| `--success-threshold` | no | Recovery bar as a trial COUNT out of `--trials`. Omit for the production 100% bar (`== trials`); set below `--trials` to explore how low a bias each reduction reaches at a relaxed rate (e.g. `--success-threshold 90 --trials 100` = 90%). Must be `1..=trials`. A sub-100% `bias_loss` is an exploration figure, not a schedulable wall. |
| `--normalized` / `--no-normalized` | at least one | Boolean orientation flags. `--normalized` = the scheme's `±k` convention (low_s for ECDSA, even-Y for BIP340 Schnorr); `--no-normalized` = raw. Pass both to calibrate both. `--normalized` is valid **only** for a zero prefix/suffix cell — it is **rejected for common and for offset** (calibrated raw-only). |
| `--seed` | no | RNG seed (default 0). |
| `--out` | no | Output file for the per-cell `bias_loss` JSONL. Omit to write to stdout. The per-class summary always goes to stderr. |

## Output and summary

The per-cell `bias_loss` records are written as **JSONL** to `--out` (a file) or
stdout — one line per calibrated cell, the same shape the former `fit-losses`
emitted, with `points = 1` since it is a single anchor. Fields are in order
`curve, algo, bias_type, bias_position, normalized, bias_loss, points`, with
`bias_offset` present only for interior (offset) cells:

```jsonl
{"curve":"SECP256K1","algo":"ECDSA","bias_type":"zero","bias_position":"prefix","normalized":false,"bias_loss":1.333,"points":1}
```

An interior (offset) cell carries `bias_position:"offset"` and a `bias_offset`
field, and is `raw`-only:

```jsonl
{"curve":"SECP256K1","algo":"ECDSA","bias_type":"zero","bias_position":"offset","normalized":false,"bias_loss":3.4,"points":1,"bias_offset":64}
```

### Filling the per-(curve, algo, class) config from the JSONL

`config/attack-params.json` is a **per-(curve, algo, bias-class)** selection,
so it is filled from the **per-cell JSONL** above — one cell
per line. For each record, set the matching cell on the resolved `(curve, algo)`
block: an `end.<class>` key (`zero_prefix` / `zero_suffix` / `common_prefix` /
`common_suffix`, or the zero-normalized `zero_prefix_normalized` /
`zero_suffix_normalized` for a `normalized:true` zero) or an
`offset.{zero,common}` entry, each taking that line's `bias_loss` (and your chosen
`min_bias`).

Alongside the JSONL, a **per-class conservative summary** is printed to **stderr**:
the **max** calibrated `bias_loss` per `(curve, {end-raw, end-normalized, offset})`
bucket. With the old algo-agnostic 3-bucket schema you pasted those maxima
directly; under the per-class config they are a conservative per-bucket **lower
bound** (the value that must dominate every cell in the bucket), coarser than the
per-class config can hold. Use the summary as a sanity floor and the JSONL for the
actual per-class values. (A future change may make `calibrate` print a paste-ready
per-class summary; for now the JSONL is the source.)

The single production evaluator of the count formula is the Go scheduler
(`internal/params`, `CountForBias` in `internal/params/formula.go`). The
summary bucket keys off position and orientation, not `bias_type` — common end is
always raw, so it lands in `end-raw`.

## Tuned-mode seeding (deprecated)

Tuned-mode seeding still exists — `bn seed-attack-params` imports JSONL into the
`bn.attack_params` table, which the scheduler reads under
`--attack-params-source=tuned` — but its data producer (`tools tune`) has been
**retired**, so there is no longer a supported way to generate fresh tuned seed
data. Tuned mode is slated for removal; **config mode is the production scheduler
source**, and `tools calibrate` feeds it via `config/attack-params.json`.
