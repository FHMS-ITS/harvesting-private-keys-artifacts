# Harvesting Private Keys at Internet Scale: A Ten Billion Signature Study of Weak Nonces in Digital Signatures - Artifacts

This repository accompanies [*Harvesting Private Keys at Internet Scale: A Ten Billion
Signature Study of Weak Nonces in Digital Signatures*](https://arxiv.org/abs/2612.18307)
(NDSS 2027). It includes signature extractors, a distributed analysis pipeline, a lattice
solver and the scripts that generate the paper’s statistics and tables.

**Evaluating the artifact?** Start with [installation](#installation), then run the
[two-minute smoke test](#kick-the-tires). Allow 30–55 minutes on eight cores for the
[full suite](#experiment-workflow). `artifact/run.sh build` builds Docker images that
include all dependencies for the experiments. You can skip the
[development setup](#getting-started).

- Repository — <https://github.com/FHMS-ITS/harvesting-private-keys-artifacts>
- [Apache-2.0 license](LICENSE). Vendored dependencies retain their own licenses. This
  includes [flatter](https://github.com/keeganryan/flatter) (LGPL-3.0, commit `d2b8026`) in
  `rust/vendor/flatter/`.

<details>
<summary>Cite the paper</summary>

```bibtex
@inproceedings{umezulike2027harvesting,
  title     = {Harvesting Private Keys at Internet Scale: A Ten Billion Signature Study of
               Weak Nonces in Digital Signatures},
  author    = {Umezulike, Samson and B{\"a}umer, Fabian and Strasda, Sebastian and
               Schinzel, Sebastian and Brinkmann, Marcus and Ising, Fabian},
  booktitle = {Network and Distributed System Security Symposium (NDSS)},
  year      = {2027},
  note      = {arXiv:2612.18307}
}
```

</details>

## Artifact evaluation

We analyzed 10.7 billion ECDSA, Schnorr (BIP340) and EdDSA signatures. The study took
17.21 CPU-years on twelve 64-core CPUs. To protect affected users, we publish aggregate
results and [withhold the signatures and recovered keys](#evaluation-limits).

Five offline experiments let you check the methods on a laptop. E1–E4 test extraction,
detection, calibration and reporting separately on samples with known outcomes. E2 keeps
the production lattice dimensions and E3 uses 100 calibration keys per setting. E5 sends
a small synthetic batch through the distributed pipeline.

**Responsible use.** The samples contain no third-party private keys. Use the artifact
only for research and defense on keys you own or have permission to test.

**AI use.** We used GPT-6.3 Astra, Mythos 5.2 and Opus 5.5 to help prepare this
artifact. We take responsibility for its contents.

### Requirements

- An x86-64 machine with eight cores, 16 GB of RAM and about 40 GB of free disk space
  for the image build.
- Linux with Bash 4.4 or later, GNU coreutils, Docker Engine and the Docker
  Compose plugin. Your account must be able to run Docker without `sudo`.
- Network access for the image build. E1–E3 run with `--network none`.
  E4 and E5 use internal Compose networks and publish no ports.

We tested on Fedora Linux with Docker Engine 29.10 and Compose 5.8. The images include Go,
Rust, Python, fplll, flatter, PostgreSQL, RabbitMQ and ClickHouse. We haven’t tested rootless
Docker, Podman, arm64 or macOS.

### Installation

Download the source archive from Zenodo and unpack it, or clone the repository.
Build the images from the source root.

```bash
artifact/run.sh build
```

The build creates seven `bn-ae/*` images. A rebuild with warm caches took about 10 minutes
on our laptop. A cold build also downloads base images, conda packages, crates and Go
modules, so it takes longer. The images occupy about 12 GB. No configuration is needed.
Run the remaining commands from the source root.

### Kick the tires

```bash
artifact/run.sh smoke
```

The smoke test runs E1 and E4 in full, a subset of E2, two E3 settings with 20 hold-out
keys each, and three E5 cases. It took 104 seconds on our laptop. Look for the final
`RESULT: PASS`. Timings will vary.

```
E5: stack ready after 14 s
E5: wall time 16 s; outputs in artifact/out/E5/
RESULT: PASS
```

### Experiment workflow

Run all five experiments in order with one command.

```bash
artifact/run.sh all
```

Check the **last** line. Each experiment prints its own result, and the suite prints
`RESULT: PASS` only if all five pass. On failure, the suite lists the failed experiments,
prints `RESULT: FAIL` and exits with a nonzero status. Use the commands below to rerun
individual experiments. **Save any reports you need first.** Each run replaces its own
directory under `artifact/out/`. See [troubleshooting](#troubleshooting) for logs.

| Experiment | Command | Our laptop | Allow on 8 cores |
| --- | --- | ---: | ---: |
| [E1 · Signature extraction](#e1-signature-extraction-c1) | `artifact/run.sh E1` | 3–4 s | 1 min |
| [E2 · Detection](#e2-detection-c2) | `artifact/run.sh E2` | 15.6 min | 15–30 min |
| [E3 · Calibration](#e3-calibration-c3) | `artifact/run.sh E3` | 9.5 min | 10–20 min |
| [E4 · Reporting](#e4-reporting-c4) | `artifact/run.sh E4` | 44 s | 1 min |
| [E5 · Full pipeline](#e5-full-pipeline-c5) | `artifact/run.sh E5` | 28 s | 1 min |

Our Intel Core i7-1260P laptop (16 threads, 32 GB RAM) ran the suite in about 27 minutes
with images already built. E2 and E3 each use eight worker processes. Allow about one
minute of hands-on time per experiment. No further preparation is needed.

### Major claims

- **C1 (Section IV, E1).** The extractors correctly identify the public key, signature and
  signed message hash for Bitcoin (ECDSA and Schnorr), Ethereum, Solana, Cardano and DNSSEC.
- **C2 (Section III, E2).** The detectors recover private keys for every class of weak nonce
  and report no false recoveries on unbiased controls. E2 covers single-signature weaknesses,
  nonce reuse within and across keys, and prefix, suffix and interior bias.
- **C3 (Sections III-C and III-D, E3).** With BKZ block size 20, the lattice attack works at
  each curve’s minimum targeted bias. This minimum is 6 bits on the 256-bit curves, 8 bits on
  P-384 and Ed448, and 12 bits on P-521. For secp256k1 ECDSA with a 6-bit zero prefix,
  52 signatures suffice.
- **C4 (Table I, E4).** From the results database, `build-artifacts.sh` automatically
  generates statistics and source tables covering the generated macro families in Table I.
  E4 checks this on sample data.
- **C5 (Sections III-E and III-F, E5).** The distributed pipeline processes a batch from
  ingestion through scheduling and attack workers to result handling.

### E1: signature extraction (C1)

```bash
artifact/run.sh E1
```

**What it does.** E1 runs the production extractors on small samples. It uses `bitcoin_sig_extract`
against a fake `bitcoind`, `ethereum-extractor` against a fake Ethereum RPC, the OpenINTEL DNSSEC
extractor on record files, and the Cardano and Solana `run()` functions with a file source. The
captured tuples go through the real gRPC validation of `bn api`.

**Pass criteria.** E1 checks 3,600 signatures from 442 keys across seven datasets.

- Every emitted tuple must match the sample, including the message hash and metadata.
  Missing or extra tuples fail the check. An independent implementation verifies the
  signatures. For Ethereum, the recovered public key must match the expected key.
- Skipped signatures must be absent. Where the extractor reports a reason, it must match
  the expected one. Solana silently skips 450 signatures due to the signature cap and
  epoch selection.
- The checker must reject all six tampered inputs (a flipped `s` bit, a deletion, a
  duplicate, a changed hash, a changed EdDSA message and an incorrect skip count).

Example rows and self-test summary follow.

```
Dataset           Code path                                      Keys    Sigs ... Check        Status
ECDSA Bitcoin     bitcoin_sig_extract (prod) + fake bitcoind      109     326 ... verify 326   ok
EdDSA Solana      solana run() + file source (ae bin)             118    2382 ... verify 2382  ok
Self-test  6/6 tamper cases rejected
RESULT: PASS
```

- **Reference:** `artifact/expected/e1.json`. **Output:** `artifact/out/E1/`.
- **Coverage.** The `Coverage` lines list transaction and record types in the samples.
  E1 exercises the production parsers on a small set of known cases. It cannot cover
  every mainnet edge case. Solana and Cardano use library entry points.
- **Limits.** E1 excludes the TLS and SSH rows of Table I. We have no recorded TLS scan,
  and the artifact omits the SSH extractor. The “Stepping Window” column concerns
  scheduling after extraction.

### E2: detection (C2)

```bash
artifact/run.sh E2
```

**What it does.** E2 generates 8,238 signatures from 808 keys using seed 2027.
The production detectors process the entire dataset without seeing the labels.
The test covers single-signature checks, the small-nonce search, nonce reuse within
and across keys, and the configured sequence of lattice tests.

**Pass criteria.** The generated dataset must match the reference SHA-256 checksum.
The detectors must never report an incorrect private key.

| Key group | Keys | Required result |
| --- | ---: | --- |
| Lattice cases | 96 | At least 93 recoveries. We observed 96. |
| Solvable algebraic cases | 294 | The expected detector recovers every key. |
| Acyclic cross-key reuse | 42 | No recoveries. |
| Unbiased controls | 360 | No recoveries. |
| Mismatched public keys | 14 | No recoveries. |
| Informational cases | 2 | Reported separately. |

The first three rows account for all 432 planted cases. The 96 lattice cases cover 48
combinations of curve, algorithm and bias type, each at the minimum configured bias and
two bits above it.

```
cell                                                 rung    b   N  rec  winner                       ladder
SECP256K1/ECDSA/zero_prefix                          wall    6  52  yes  zero/prefix/raw 6@52         1111
planted 96/96 (allowed misses ≤ 3)  misses: none
controls (360): recovered 0  full ladder run 360/360  signing-key leaks 0
algebraic controls 336: recovered 0
SCORE: PASS
RESULT: PASS
```

- **Reference:** `artifact/expected/e2-reference.json` (SHA-256 of the generated dataset and
  labels).
  **Output:** `artifact/out/E2/` (`report.json`, one log per step).
- **Run time:** 15.6 min on the reference machine, of which 15.3 min are lattice work.
- **Scale-down:** lattice cells use the signature counts and lattice dimensions of the
  production configuration, so the scale-down reduces the number of keys, not the difficulty of
  an attack. Small nonces are searched up to 2^20 instead of 2^32 with the same code.
- **Limitations:** keys and nonces are generated, not real. Ten cells (raw secp256k1, normalized
  P-curves) have no production data source and are tested anyway. Scheduling uses oldest-N
  windows only. E5 covers the distributed pipeline. The generator and scorer share a
  Python signer. The detectors are independent of both.

### E3: calibration (C3)

```bash
artifact/run.sh E3
```

**What it does.** Each row represents one setting (called a *cell* in the output).
A setting specifies the curve, algorithm, bias type and bias size. For each of 15 settings,
`tools calibrate` estimates the required signature count using 100 synthetic keys
(seed 4242), as in the paper. E3 then tests the configured count on 100 fresh keys
(seed 4243).

**Pass criteria.** Read `Δm` as the estimated count minus the configured count.

- For the 11 anchor settings, `Δm` must lie in [−4, +5]. For the other four settings,
  only the upper bound of +5 applies. We fixed these bounds using ten seeds.
  See `window.provenance` in [cells.json](artifact/e3/cells.json) for the measurements.
- At the configured count, each setting must recover at least 90 of 100 fresh keys.
  Our reference run recovered all 100 in every setting.
- All four checks in [claims.json](artifact/e3/claims.json) must pass.

| Check | What E3 verifies |
| --- | --- |
| PC1 | 52 signatures for secp256k1 ECDSA with a 6-bit zero prefix (`k1-zp-6`). |
| PC2 | The minimum targeted bias across classes is 6 bits for secp256k1, secp256r1 and Ed25519, 8 bits for P-384 and Ed448, and 12 bits for P-521. |
| PC3 | BKZ block size 20 and 100 calibration keys per setting. |
| PC4 | At least 16 bits for common interior offsets (`k1-co-16`). |

```
cell             b role   config loss→m  measured loss→m    Δm accepted m  hold-out  verdict
k1-zp-6          6 anchor 1.0 → 52       0.9 → 51           -1 [48, 57]    100/100   PASS
p521-zp-12      12 anchor 1.0 → 48       1.0 → 48           +0 [44, 53]    100/100   PASS
ed448-zp-8       8 anchor 1.3 → 67       1.3 → 67           +0 [63, 72]    100/100   PASS
  PC1 PASS  6-bit zero prefix on secp256k1 ECDSA with 52 signatures (Abstract, Sec. III-D)
wall time 9m29s on 8 procs
```

- **Output:** `artifact/out/E3/` (`report.json`,
  `cal-<cell>.log`, `rung-<cell>.log`).
- **Coverage.** The 15 settings include the minimum targeted bias for each curve,
  higher biases and interior offsets. The estimated count varies by a few signatures
  across seeds. The hold-out test checks the configured count directly. For example,
  the first row estimates 51 signatures and tests all 100 fresh keys at 52.

### E4: reporting (C4)

```bash
artifact/run.sh E4
```

**What it does.** E4 starts temporary PostgreSQL and ClickHouse services, loads 141
scenarios from `analysis.seed` and runs the paper’s `build-artifacts.sh` script.
Step 1 (wallet balances) requires archive nodes, a Solana snapshot and historical
CoinGecko prices, so E4 skips it. Steps 2–5 run offline and produce correlations,
paper files, figures and SQLite snapshots.

**Pass criteria.**

- `tables/numbers.tex` and `tables/sources.tex` must match the files under
  [artifact/expected/e4/](artifact/expected/e4/) byte for byte. E4 ignores only the
  `% Generated:` timestamp in `numbers.tex`.
- All five paper files must match the SHA-256 checksums in
  [PROVENANCE.txt](artifact/paper-macros/PROVENANCE.txt).
- The sample must cover all 110 generated macros used in Table I. It covers 15 by exact
  name and 95 by family only because some sources and cases are absent from the sample.
  This check compares names and families, not numerical values.

**Reading the totals.** E4 reads the paper column from the archived
`data/gen-numbers.tex` and computes only the sample column.

| Metric | Paper (archived) | Sample (computed) |
| --- | ---: | ---: |
| Signatures analyzed | 10,696,664,061 | 968 |
| Recovered private keys | 410,566 | 153 |

The sample database already contains recovery outcomes. E4 checks how the reporting
script aggregates them. Recomputing the paper’s Section V counts and Table I values
would require the withheld data.

- **Output.** See `artifact/out/E4/result.txt` for comparisons, `stack.log` for service
  logs and `run/build/` for generated files.
- **Limits.** E4 generates findings tables, CSVs, detail files, a sample version of
  Fig. 1 and SQLite snapshots without comparing them to references.

### E5: full pipeline (C5)

```bash
artifact/run.sh E5
```

**What it does.** E5 starts the API, ingestion worker, dispatcher, result handler,
four attack workers, PostgreSQL, RabbitMQ and ClickHouse in Docker Compose.
`bn verify-pipeline` submits 112 synthetic cases through the gRPC API.

**Pass criteria.** All 112 cases must pass.

- For each planted weakness, the pipeline must return the correct private key and
  cause. Cases cover lattice bias, nonce reuse within a key and nonces equal to the
  private key, a public key coordinate or the message hash.
- All seven controls must remain unrecovered. Each must have at least one scheduled
  test. The attempt ledger must contain exactly the 1,360 scheduled lattice tests
  across these controls, all unsuccessful.

```
[PASS] synth-dup-r-secp256k1  expected=KEY_STATE_BROKEN_DUPNONCE actual=KEY_STATE_BROKEN  (204ms)
[PASS] synth-failure-secp256k1-ecdsa  expected=KEY_STATE_ACTIVE actual=KEY_STATE_ACTIVE  (1.017s)
summary: total=112 pass=112 fail=0 error=0
RESULT: PASS
```

- **Output:** `artifact/out/E5/` (`verify.txt`, `report.json`, `stack.log`).
- **Run time:** 28 s, of which 17 s are stack start-up.
- **Coverage.** One dispatcher and four workers exercise the full batch workflow.
  Most synthetic lattice cases leave only 24 unknown bits. E2 and E3 test behavior
  near the paper’s thresholds. E2 also covers cross-key reuse and small nonces.
- **Limits.** E5 excludes throughput, incremental reassessment, chronological windowing,
  cross-source pooling and the background reuse solver.

### Evaluation limits

- **Raw data.** The 10.7 billion signatures, the recovered private keys, non-trivial nonces and
  the list of affected keys are withheld. Many affected wallets still hold funds and their owners
  cannot be reached (see the Ethical Considerations of the paper). We share aggregates only:
  the number files of the paper in `artifact/paper-macros/`.
- **Scale.** The 17.21 CPU-years on a server fleet are not reproducible on a laptop. E2 and E3
  retain production lattice settings. E5 tests batch processing. The experiments exclude fleet
  performance, alternative scheduling strategies and the association between signing
  architecture and nonce reuse.
- **TLS and SSH gathering.** Not covered by E1 (see above).
- **Table II and Figs. 1-2.** Table II summarizes prior work. Figs. 1-2 plot per-key data that we
  withhold.
- **Sample provenance.** Everything under `artifact/samples/e1/` was generated by the authors
  from fixed seeds with their own keys, except one public Cardano Byron block (see
  `artifact/samples/e1/NOTICE`). The generators are not part of the artifact.

### Troubleshooting

- **`error: image bn-ae/... missing`:** run `artifact/run.sh build` first.
- **Ports.** E4 and E5 use internal Compose networks without publishing ports.
- **Disk:** the build needs space for its caches and the finished images at the same time.
  `docker system df` shows usage.
- **Leftovers:** E1-E3 use `docker run --rm`. E4 and E5 remove their stacks and volumes on exit,
  also after a failure (if that fails, the script prints a `docker ps -a` command to inspect).
  Each run replaces its own `artifact/out/<exp>/`, so reruns need no cleanup.
- **SELinux:** `artifact/out` is mounted with `:z`, so Docker relabels it and the container
  (running as your user id) can write to it. No manual `chcon` is needed.
- **Logs:** every step writes a log under `artifact/out/<exp>/` (E1: one log per process, E2:
  `<step>.log`, E3: `cal-<cell>.log`, `rung-<cell>.log`, E4/E5: `stack.log`).

### Customization

The images run the code and inputs baked in at build time. To change inputs, edit the files
and rebuild (`artifact/run.sh build`). The exact command of each experiment is in
`artifact/run.sh` (`in_image_task` for E1–E4, `run_e5` for E5).

- **E3 cells and seeds:** `artifact/e3/cells.json` lists the cells (curve, algorithm, class,
  bias, offset), the seeds (`seed`, `holdout_seed`), the number of keys (`trials`,
  `holdout_trials`) and the window. The paper claims are in `artifact/e3/claims.json`.
- **Attack configuration:** `config/attack-params.json` (signature counts, lattice parameters;
  used by E2, E3, E5).
- **E2 seed:** `SEED` in `artifact/e2/run.py`. E2 checks the dataset hash against
  `artifact/expected/e2-reference.json`, so a new seed or attack configuration fails that check.
- **Single E5 cases:** `bn verify-pipeline` takes `--case-id <id>` (repeatable, with
  `--case-manifest`); case ids are in `internal/verify/corpus/testdata/synth/*.jsonl`.
  `artifact/run.sh E5-smoke` runs three. For others, call the verify service yourself:

```bash
export BN_AE_TAG=ndss27-ae-v1
C="docker compose -p bn-ae-e5 -f artifact/e5/compose.yaml"
$C up --detach --wait
$C --profile verify run --rm -T verify verify-pipeline \
  --corpus /opt/bn-ae/corpus/synth \
  --case-manifest /opt/bn-ae/corpus/config-mode.manifest.json \
  --attack-params-config /etc/bn/attack-params.json \
  --case-id synth-dup-r-secp256k1
$C --profile verify down --volumes
```

## The system

The pipeline ingests `(pubkey, signature)` pairs from eight extractor families (Bitcoin,
Ethereum, Solana, Cardano, APKs, DNSSEC, PyPI, TLS), stores every signature once, recovers keys
from duplicate-`r` reuse on ingest, and schedules lattice attacks once a key has enough signatures
for the tuned recovery threshold. Attack workers are stateless and scale to about 1000 instances.
EdDSA is in scope for hedged or faulty-RNG signers. Standard RFC 8032 EdDSA derives its nonce
deterministically.

```
extractors ─gRPC─▶ bn api ─▶ RabbitMQ ─▶ bn ingest-worker ─▶ PostgreSQL
                                                                     │
                                                            bn schedule-dispatch
                                                          (embeds N-oldest sigs)
                                                                     │
                                                                  RabbitMQ
                                                                     │
                                                                     ▼
                       bn result-handler ◀─ RabbitMQ ◀─ attack-worker (Rust, ~1000×)
                              │
               ┌──────────────┴──────────────┐
               ▼                             ▼
   ClickHouse (every attempt)    PostgreSQL (recoveries)
```

- **Go I/O plane:** one binary `bn` (`cmd/bn`): `api`, `ingest-worker`, `schedule-dispatch`,
  `result-handler`, `migrate` and operator one-shots.
- **Rust attack worker:** the `rust/` workspace constructs Hidden Number Problem (HNP) instances
  and calls fplll and the vendored flatter through an FFI. Jobs carry their signatures, so workers never query the database.
  The `tools` binary holds the
  calibrator used by E3.
- **Storage:** PostgreSQL is the primary operational store. ClickHouse holds the attempts
  ledger (one row per attack attempt). RabbitMQ sits between
  the stages. Protobuf schemas are in `schemas/biased_nonces/v1/`, bindings in `schemas/gen/`.

### Getting started

The repository uses [pixi](https://pixi.sh). pixi does not provide Rust: install
[rustup](https://rustup.rs), which fetches the toolchain pinned in `rust-toolchain.toml` (1.96.1, as
in the Docker images) on first use. `pixi run check` also needs `rustup component add clippy
rustfmt`.

```bash
git clone https://github.com/FHMS-ITS/harvesting-private-keys-artifacts.git
pixi install               # default env: Go, buf, ruff, pytest and the C/C++ toolchain for the FFI
pixi run check             # full gate: schemas, Go, Rust, docs, analysis
pixi run all               # check + all test suites (needs Docker for testcontainers)
```

### Deployment

`docker-compose.yaml` defines the profiles `controller` and `worker`. Create `.env` with
`scripts/setup-env.py controller` or `scripts/setup-env.py worker`, or copy `.env.sample`.

```bash
docker compose --profile controller up -d postgres rabbitmq clickhouse  # controller host
docker compose --profile controller run --rm bn-migrate                 # PostgreSQL migrations
docker compose --profile controller run --rm bn-migrate migrate-ch up   # ClickHouse migrations
docker compose --profile controller up -d
docker compose --profile worker up -d --scale attack-worker=64  # each worker host
```

The data plane is plaintext on one trusted network segment.
See the
[operator runbook](docs/reference/runbook.md).

### Documentation

[Architecture overview](docs/architecture/overview.md), [glossary](CONTEXT.md),
[attack mathematics](MATH.md), and
[reference pages](docs/reference/) (schemas, database, CLI, observability, runbook).
`pixi run docs` builds the MkDocs site.
