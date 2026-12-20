# Git extractor (DEPRECATED)

> **DEPRECATED.** No longer part of the active extractor set; retained for
> reference but unmaintained.

Extracts ECDSA signatures from **signed Git commits** across GitHub — three
signing schemes: **PGP**, **SSH (`sshsig`)**, and **X.509 / S-MIME (CMS)** — and
submits them to `bn api` as Bundles over gRPC (unary `SubmitBatch`).

Full architecture write-up: [`docs/extractors/git.md`](../../docs/extractors/git.md).

It is a **two-stage** producer, so it lives in two sub-projects:

| Stage | Dir | Language | Role |
|---|---|---|---|
| **collect** | [`collector/`](collector/) | Go | GitHub `/repositories` walk → mirror clone (`--filter=tree:0`) → scrape signed commits' **raw bytes** → PostgreSQL (`gh_repos`, `gh_sig_commits`) |
| **extract + recover** | [`extractor/`](extractor/) | Rust | read `gh_sig_commits` → strip the `gpgsig` header → parse PGP/SSH/X.509 → recompute the signed digest per scheme → recover/read the public key `Q` → **verify every signature** → `SubmitBatch` |

The collector stores each signed commit's raw `git cat-file` bytes so the
recover stage rebuilds the signed pre-image byte-for-byte **offline** (no live
re-clone). All EC math (verify, SEC1 §4.1.6 key recovery for PGP, compression)
goes through the shared `rust/crates/curve-ops`, the only layer covering the
full PGP curve band (NIST + secp256k1 + Brainpool).

## Quick start

Register the source once (one source for all three schemes; `{scheme}` is in
per-signature metadata):

```sh
bn register-source --name git --no-normalized \
  --description "ECDSA from signed Git commits (PGP / SSH / X.509)"
```

**1. Collect** (needs a GitHub token + a PostgreSQL DSN for the `gh_*` tables):

```sh
export GITHUB_TOKEN=ghp_…
export DATABASE_URL=postgres://user:pass@host:5432/gitcollector
go -C collector build -o git-collector ./...
WORKDIR=./repos CLONE_WORKERS=8 PROCESS_WORKERS=8 ./collector/git-collector
```

Optional env knobs: `WORKDIR` (clone scratch, default `./repos`),
`CLONE_WORKERS` / `PROCESS_WORKERS` (default 8 each), `KEEP_CLONED` (default
`false`). The crawl is long-running; interrupt with `Ctrl-C` and re-run to
resume (uncloned/unscraped repos are re-enqueued).

**2. Extract + recover + submit:**

```sh
cargo build --release --manifest-path extractor/Cargo.toml
./extractor/target/release/git-extractor \
  --database-url "$DATABASE_URL" --api-addr http://bn-api:50051
```

Extractor flags (`--help`):

| Flag | Default | Meaning |
|---|---|---|
| `--database-url` (env `DATABASE_URL`) | — (required) | collector's `gh_*` PostgreSQL DSN |
| `--api-addr` | — (required) | `bn api` gRPC endpoint `http://host:port` |
| `--source` | `git` | registered bn.sources name |
| `--after-id` | `0` | resume cursor (`gh_sig_commits.id` to start after) |
| `--batch-size` | `1000` | rows fetched per page |
| `--no-keyserver` | off | disable the PGP keyserver lookup (forces SEC1 recovery) |
| `--submit-timeout-secs` | `30` | per-`SubmitBatch` timeout |

> The PGP keyserver lookup (HKP across keys.openpgp.org / keyserver.ubuntu.com /
> pgp.mit.edu) is **on by default** and reaches the network. Pass
> `--no-keyserver` for a fully offline run (PGP keys are then recovered from the
> signatures alone).

## Tests

```sh
go   -C collector test ./...
cargo test --manifest-path extractor/Cargo.toml
```

Wired into the repo gate as `pixi run git-collector-{build,vet,test}` and
`pixi run git-extractor-{build,clippy,test}` (build/vet/clippy in `check`, tests
in `all`). The extractor's end-to-end tests build **real** ECDSA signatures
(via OpenSSL) over each scheme's exact pre-image and assert the full
strip → parse → frame → recover → verify pipeline reproduces them — pinning the
correctness-critical per-scheme `h` framing without a legacy corpus.
