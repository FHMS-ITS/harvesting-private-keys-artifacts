# Attack-engine findings (benchmarks + rejected approaches)

Measured results, tuning conclusions, and **rejected optimizations** for the lattice
attack worker (`rust/crates/{lattice-ffi,hnp,tools,worker}`). This is the durable home
for research findings that used to live as scratch notes. When a finding here conflicts with the code, re-measure
— every number is point-in-time.

## The lattice reduction is the floor (do not optimize it)

The per-attempt cost is ~98% lattice reduction; everything around it (build → FFI
marshal → decode+predicate) was profiled and cut. The reduction
itself is off-limits — it fixes recovery yield / paper validity.

- **Overhead cuts:** modular inverse via crypto-bigint `U256::inv_odd_mod`
  (~8.3× on the inverse), `Curve::params()` memoized behind a
  `LazyLock`, `t_last⁻¹` reuse in decode. Net ~0.3 ms/attempt.
- **Predecessor hotspot:** the per-attempt hotspot was *originally* the recovery
  predicate's naive affine `scalar_mul` in `α·G == pubkey` (~28–33 ms/call), fixed
  with per-curve fixed-base backends (k256/p256/p384/p521 RustCrypto + an
  in-crate Jacobian ladder for brainpool, `curve-ops/src/lib.rs`). **Re-profile before
  assuming the next bottleneck** — after these, the reduction is the only lever left.
- **Rejected — binary mpz FFI:** marshalling is only ~1.9% of the
  reduction wall; a sign+zero-carrying binary protocol both directions plus a C++
  rewrite would reclaim less than the safe changes at far higher risk. Don't do it.

## Reducer choice: cached BKZ-20 vs flatter

- **Cache the fplll strategy file.** `cached_strategies()` in `lattice-ffi/src/shim.cc`
  is a ~13× BKZ speedup and is committed. The worker image builds from
  `COPY rust/` (the working tree, not a git checkout), so a strategy change left only in
  the working tree silently regresses any clean rebuild — keep it committed.
- **Timing crossover:** cached BKZ-20 beats flatter below dim ≈ 23; flatter wins above.
- **Success-rate regime (opposite axis):** BKZ-20 dominates flatter at 4–6-bit bias;
  they reach parity at ≥ 7 bits. So BKZ-20 is the better default at low bias / low dim,
  flatter at high dim.
- No MPFR in the production reducer.

## Precision (MPFR retry) — HNP yes, EHNP offset no

- **"infinite loop in babai" is a double-precision Gram–Schmidt failure** on high-bias
  Kannan bases; the fix is an MPFR retry at precision ≈ bias_size (capped at the curve
  order width). Implemented as `BabaiRetryBkz` in `lattice-ffi/src/lib.rs`
  (one shared `reducer_from_params` bkz arm; per-curve retry ceilings 256/384/512/521).
- **MPFR does NOT fix low-bias *offset* (EHNP) recovery.** That collapse is reduction-
  *strength*-bound, not precision-bound — the EHNP low-bias cells never raise the
  babai-loop error, so the retry never fires. The lever there is **block size**, not
  precision. Large-curve offset cells (secp384/521, brainpool384/512, Ed448) are excluded
  from production `config/attack-params.json` for this reason.
- **Floors:** lattice recovery is infeasible below ~4-bit nonce bias (never tune
  `--min-bias` to 1–3); offset/EHNP is reduction-strength-bound around ~12 bits.

## Rejected optimizations (measured — do not re-derive)

- **Warm-start slide windows:** reusing window *j*'s reduced basis to seed *j+1* is
  **1.2–3.7× SLOWER** — the `n·I`-diagonal basis is already the fast start.
- **Linear / Xu window pre-filter:** shelved — **< 1% fleet win** under the real BTC
  dimension distribution. Weight per-cell perf wins by high-dim-dominated *fleet time*,
  not attempt counts.
- **Slide all-fail profile:** reduction is 93–99% of an all-windows-fail job and its
  share grows with dim — there is no glue lever; bound the dim tail instead.

## Reuse-graph solvers

- **Keep the cycle solver's shortest-cycle bootstrap** (`internal/reuse/cycle.go`:
  `shortestCycleEdges`/`tryCycleSigns`/`signRecover`). Do **not** rewrite it to a
  global 2^loops enumeration — that regresses dense components. `--reuse-max-component-nodes`
  (default 4096) bounds the walk.

## Small-nonce Bloom + BSGS (secp256k1, 32-bit)

Pre-implementation spike (later shipped): hot-path probe 255–289 ns/sig
(negligible), resident bitset 9.6–14.4 GB, one-time build 6.3 min on 16 cores via dcrec
Jacobian add + **one Montgomery batch inversion per ~1024-pt segment** (naive per-step
`ToAffine()` is *slower* than the status quo — batch the inverse). BSGS confirm gotcha:
the giant-step walk hits the point at infinity exactly when k is a multiple of m,
silently corrupting a Montgomery batch — pull `Z=0` entries out and handle directly.

## Worker is single-threaded by design

Parallelism is by **instance count** (~200/box), not threads: `flatter::ComputationContext
cc(1)`; `OMP_NUM_THREADS=1`/`OPENBLAS_NUM_THREADS=1` in `Dockerfile.attack-worker`. Any
BLAS/OpenMP thread cap must live in the image ENV, not in code.

## Benchmarks (for the record)

- **Rust vs Sage:** ~1.2× on the reduction, ~1.4–1.5× on a full attempt (plus Sage
  startup) — **not** the folklore "100×". Identity gate 28/28.
- **Rewrite-vs-legacy Schnorr-BTC recovery gap is reducer *tuning* (bkz-20 vs flatter),
  not an engine bug** — 0 engine defects found (646/646 vs 618/646 in the reducer
  comparison).
