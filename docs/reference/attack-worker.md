# Attack worker — math layer & FFI

The Rust `attack-worker` workspace (`rust/`) holds the biased-nonce recovery
math: three library crates (`curve-ops`, `hnp`, `lattice-ffi`) with no I/O, plus
the `worker` binary that wires them to the queues (the fetchless consume loop;
see [cli.md](cli.md)).

## Crates

| Crate | Role |
|---|---|
| `curve-ops` | Generic short-Weierstrass arithmetic over `num-bigint` for all 7 Weierstrass curves (secp256k1, NIST P-256/384/521, and the deprecated brainpoolP256/384/512r1 — dropped from scope, retained here for decode/recovery only) from their `(p,a,b,G,n)` domain parameters: scalar-mul, SEC1 compressed encode/decode, BIP340 challenge. A separate `eddsa` module covers the two Edwards curves (Ed25519, Ed448) for EdDSA, delegating twisted-Edwards point ops to audited backends. Public data only — no constant-time guarantee. `Curve::canonical_name` / `from_canonical_name` is the single Rust-side curve string⇄enum table (the uppercase SECG wire names, e.g. `SECP256K1`), shared by the tuner output and the parity-corpus replay. |
| `hnp` | HNP Kannan-embedding construction (centering, eliminate-alpha incl. the `eliminate_alpha=false` rational path), candidate-α decoder, and the uSVP-with-predicate solver, with an `ehnp` module for interior-offset bias. `build_{ecdsa,schnorr,eddsa}_hnp` / `solve_{ecdsa,schnorr,eddsa}` — each `solve_*` owns its recovery predicate, so callers pass the curve + public point, not a closure; the free-predicate `solve` is the internal/test seam. The `Reducer` trait keeps it FFI-free for tests (`IdentityReducer`). |
| `lattice-ffi` | `cxx` bridge to the lattice reductions: `FlatterReducer`, `LllReducer`, `BkzReducer`, each `impl hnp::Reducer`. Owns `reducer_from_params(name, &reduction_params)` — the single decoder turning a `(reduction, reduction_params)` pair into a reducer (fail-loud `ReducerSpecError` on unknown reduction / missing param), used by the worker's dispatch, the offline `tools`, and the parity test so the param-key shape lives in one place. Every BKZ reducer is wrapped in `BabaiRetryBkz`, which retries once at MPFR precision on a double-precision Gram-Schmidt failure. |

The math vocabulary follows the project glossary (`CONTEXT.md`) — `BiasType`,
`BiasPosition`, `NonceBias`, "solver" vs "reduction", candidate α. The `Curve` /
`Algo` enum values are in [constants.md](constants.md); the recovery math
(closed forms, `bits2int` width rule, curve→hash pairing) is in
[MATH.md](../math.md).

## FFI build prerequisites

`lattice-ffi` builds the **vendored flatter** source and links **fplll from conda**.
Build deps come from the pixi default env (`eigen`, `gmp`, `mpfr`, `libopenblas`,
`fplll`, `cmake`, `cxx-compiler`). First-time setup:

```bash
pixi install                       # pulls the FFI build deps
pixi run cargo-build               # build.rs builds flatter + the cxx shim
```

`build.rs` resolves `CONDA_PREFIX` (fails loud if unset — always build via
`pixi run`), builds flatter with the `cmake` crate, compiles `src/shim.cc`, and
links flatter + fplll/gmp/mpfr/openblas/gomp with an rpath so tests run without
`LD_LIBRARY_PATH`. The flatter reducer runs single-threaded
(`ComputationContext(1)`) for determinism.

## Reductions

The basis crosses the FFI boundary as an FPLLL-format text string; both flatter
and fplll parse/emit it natively. BKZ loops ("infinite loop in babai") on very
low-dimension HNP lattices — use `signature_count ≥ 8` (dimension ≥ 9) for BKZ.

## Parity corpus

Correctness is locked against the legacy Sage reference.
`rust/parity-corpus/corpus.jsonl` is a committed 32-entry designed coverage
matrix (the Sage generator re-solved each cell before emitting). The Rust test
`rust/crates/worker/tests/parity.rs` replays the stored signatures and asserts
the recovered private key matches — outcome + key only, never the reduced basis.
The corpus `curve`/`algo`
labels use the canonical uppercase wire names (`SECP256K1`, `ECDSA`), parsed
through `Curve::from_canonical_name` and the `hnp` bias-name seam. The Sage
generator (`rust/parity-corpus/gen_corpus.py`) imports the removed `biased_nonces`
Sage package, so the committed corpus is frozen.

## Tasks

```bash
pixi run cargo-build        # build (incl. the FFI)
pixi run cargo-test         # unit + integration (incl. parity)
pixi run cargo-clippy       # -D warnings (gates `check`)
pixi run cargo-bench        # criterion wall-time per reduction
```
