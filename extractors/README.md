# Extractors

The **external producers** that feed the `bn` pipeline. Each extractor harvests
ECDSA (and, for bitcoin, BIP340 Schnorr) signatures from one ecosystem and
submits them to `bn api` as `Bundle`s over the gRPC `IngestService` — the single
contract every producer shares. They are intentionally **outside** the 8-stage
pipeline rewrite (the pipeline defines the boundary they submit to).

Architecture: [`docs/extractors/overview.md`](../docs/extractors/overview.md);
each extractor has a per-source design page under
[`docs/extractors/`](../docs/extractors/).

## The contract

Every extractor submits `Bundle`s (one per target pubkey: compressed SEC1
pubkey + `Curve` + `Algo` + registered `source` + ≥1 `Signature`, each carrying
the fixed-width big-endian `msg_hash` / `r` / `s`). Two RPCs:

- **`SubmitStream`** (client-streaming) — live taps: bitcoin, ethereum, dnssec.
- **`SubmitBatch`** (unary) — offline batch jobs: tls, pypi, apk, git.

**Register the source first** (the ingest API rejects an unregistered `source`).
`normalized` is the per-source nonce orientation and is **load-bearing for
recovery** — `--normalized` = the scheme's low-S / even-Y convention
is applied; `--no-normalized` = raw, as-signed:

```sh
bn register-source --name <source> (--normalized | --no-normalized) --description "…"
```

## Inventory

| Producer | `source` | `normalized` | Lang | Cadence | Dir | Page |
|---|---|---|---|---|---|---|
| Bitcoin | `bitcoin` (+ forks) | `true` | Rust | stream | [`bitcoin/`](bitcoin/) | [bitcoin.md](../docs/extractors/bitcoin.md) |
| Ethereum | `eth-mainnet` (+ `eth-gnosis`, `eth-polygon`, `eth-bsc`) | `true` | Rust | stream | [`ethereum/`](ethereum/) | [ethereum.md](../docs/extractors/ethereum.md) |
| DNSSEC crawler (deprecated) | `dnssec` | `false` | Go | stream | [`dnssec/`](dnssec/) | [dnssec.md](../docs/extractors/dnssec.md) |
| OpenINTEL | `dnssec` | `false` | Go | batch | [`openintel/`](openintel/) | [openintel.md](../docs/extractors/openintel.md) |
| TLS | `tls` | `false` | Go | batch | [`tls/`](tls/) | [tls.md](../docs/extractors/tls.md) |
| PyPI (deprecated) | `pypi` | `false` | Go | batch | [`pypi/`](pypi/) | [pypi.md](../docs/extractors/pypi.md) |
| APK (deprecated) | `apk` | `false` | Rust | batch | [`apk/`](apk/) | [apk.md](../docs/extractors/apk.md) |
| Git (deprecated) | `git` | `false` | Go + Rust | batch | [`git/`](git/) | [git.md](../docs/extractors/git.md) |
| Solana | `solana` | `false` | Rust | stream (per-epoch) | [`solana/`](solana/) | [solana.md](../docs/extractors/solana.md) |
| Cardano | `cardano` | `false` | Rust | stream (n2n) | [`cardano/`](cardano/) | [cardano.md](../docs/extractors/cardano.md) |

## Running each

Each extractor has its own README with the full flag table; the one-liners below
assume the source is already registered and `bn api` is reachable.

**Bitcoin** (Rust; needs a bitcoind RPC) — [`bitcoin/README.md`](bitcoin/README.md):

```sh
cargo build --release --manifest-path bitcoin/Cargo.toml
./bitcoin/target/release/bitcoin_sig_extract --source bitcoin \
  --rpc-url http://user:pass@bitcoind:8332 --grpc-endpoint http://bn-api:50051
```

**Ethereum** (Rust; one process per chain) — [`ethereum/README.md`](ethereum/README.md):

```sh
cargo build --release --manifest-path ethereum/Cargo.toml
BN_EXTRACTOR_CHAIN=ethereum BN_EXTRACTOR_RPC_URL=http://archive:8545 \
BN_API_URL=http://bn-api:50051 ./ethereum/target/release/ethereum-extractor
```

**Cardano** (Rust; reads immutable blocks from a synced `cardano-node` over n2n) —
[`cardano/README.md`](cardano/README.md). The `tonic-build` step needs `protoc` on
`PATH` (or `PROTOC=`):

```sh
cargo build --release --manifest-path cardano/Cargo.toml
./cardano/target/release/cardano-extractor \
  --node-addr 127.0.0.1:3001 --bn-api-url http://bn-api:50051 --once
```

**DNSSEC** (Go crawler) — [`dnssec/README.md`](dnssec/README.md):

```sh
go -C dnssec/crawler build -o dnssec_crawler ./...
./dnssec/crawler/dnssec_crawler crawl --input domains.txt --state-dir ./state --api-addr bn-api:50051
```

**TLS** (Go; over zgrab2 scan files) — [`tls/README.md`](tls/README.md):

```sh
go -C tls build -o tls_extractor ./...
./tls/tls_extractor --input 'https-scan-*.jsonl' --api-addr bn-api:50051 --state-dir ./state
```

**PyPI** (Go; crawls the Simple index) — [`pypi/README.md`](pypi/README.md):

```sh
go -C pypi build -o pypi_extractor ./...
./pypi/pypi_extractor --index-url https://pypi.org --api-addr bn-api:50051 --state-dir ./state
```

**APK** (Rust; over a corpus of `.apk` files) — [`apk/README.md`](apk/README.md):

```sh
cargo build --release --manifest-path apk/Cargo.toml
./apk/target/release/apk-extractor --input 'apks/**/*.apk' --api-addr http://bn-api:50051
```

**Git** (Go collector + Rust extract/recover; two stages) — [`git/README.md`](git/README.md):

```sh
# 1. collect signed commits into PostgreSQL (needs GITHUB_TOKEN + DATABASE_URL)
go -C git/collector build -o git-collector ./... && ./git/collector/git-collector
# 2. extract + recover + submit
cargo build --release --manifest-path git/extractor/Cargo.toml
./git/extractor/target/release/git-extractor --database-url "$DATABASE_URL" --api-addr http://bn-api:50051
```

## Build & test (repo gate)

Each extractor is its own module/crate (outside the root Go module and the
`rust/` workspace) wired into the pixi gate. The `*-build` / `*-vet` / `*-clippy`
tasks run in `pixi run check`; the `*-test` tasks run in `pixi run all`:

```sh
pixi run check        # builds + lints every extractor (+ the rest of the repo)
pixi run all          # check + every extractor's tests

# or one extractor at a time, e.g.:
pixi run git-extractor-test
pixi run git-collector-test
pixi run apk-extractor-test
```

Some integration tests (bitcoin, the git collector's DB path) use
`testcontainers` and need Docker running.
