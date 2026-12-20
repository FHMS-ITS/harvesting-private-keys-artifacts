# Ethereum extractor

Standalone Rust crate that extracts ECDSA signatures from tier-(iii) EVM L1
chains — **Ethereum mainnet, Gnosis, Polygon PoS, BSC** — and streams them to
`bn api` as Bundles over gRPC (client-streaming `SubmitStream`). Streaming
producer: `block → process_block → SubmitStream`, no msgpack staging. One
process drives one chain.

Full architecture write-up: [`docs/extractors/ethereum.md`](../../docs/extractors/ethereum.md).

Coverage: secp256k1, all EIP-2718 typed-transaction arms (legacy, 2930, 1559,
4844, 7702). The signer's pubkey is recovered from `(r, s, y_parity)` and
checked by re-deriving the sender address.

## Quick start

Each chain writes to its own registered `bn.sources` source — the `eth-<chain>`
name (`eth-mainnet`, `eth-gnosis`, …), distinct from the `BN_EXTRACTOR_CHAIN`
value (chain `ethereum` → source `eth-mainnet`). EIP-2 mandates low-S, so
register `--normalized`. The `tonic-build` step needs `protoc` on `PATH` (or
`PROTOC=`; the repo's pixi env ships one):

```sh
bn register-source --name eth-mainnet --normalized \
  --description "Ethereum mainnet"

cargo build --release
BN_EXTRACTOR_CHAIN=ethereum \
BN_EXTRACTOR_RPC_URL=http://archive-node:8545 \
BN_API_URL=http://bn-api:50051 \
  ./target/release/ethereum-extractor
```

Config (flags or env, `--help` for the full set):

| Flag (env) | Meaning |
|---|---|
| `--chain` (`BN_EXTRACTOR_CHAIN`) | `ethereum` / `gnosis` / `polygon` / `bsc` (required) |
| `--rpc-url` (`BN_EXTRACTOR_RPC_URL`) | archive-node JSON-RPC endpoint (required) |
| `--bn-api-url` (`BN_API_URL`) | `bn api` gRPC endpoint (required) |
| `--submit-concurrency` (`BN_EXTRACTOR_SUBMIT_CONCURRENCY`) | concurrent in-flight `SubmitStream` calls (default 16, ≥1) — pipelines submit acks with fetch+recover so a backfill isn't gated by per-block round-trips |
| `--reorg-window` (`BN_EXTRACTOR_REORG_WINDOW`) | override the per-chain ring-buffer K |
| `--start-block` / `--end-block` | bounded backfill range |
| `--state-dir` (`BN_EXTRACTOR_STATE_DIR`) | progress.json location (per-chain subdir) |
| `--metrics-addr` (`BN_METRICS_ADDR`) | `host:port` to serve Prometheus `/metrics`; empty/unset = off |

`--metrics-addr "<host>:<port>"` serves a Prometheus `/metrics` endpoint exposing
keys/s (`rate(ethereum_extractor_bundles_submitted_total[5m])`) and sigs/s
(`sum(rate(ethereum_extractor_extracted_total[5m]))`), every counter carrying a
`chain` const label. The `ethereum-extractor` service (its own compose project,
`deploy/extractors/ethereum/`) runs this and is scraped by the controller Prometheus; see the
design doc's [Metrics section](../../docs/extractors/ethereum.md#metrics-and-observability).

## Tests

```sh
cargo test
```

Wired into the repo gate as `pixi run ethereum-extractor-{build,clippy,test}`
(build + clippy in `check`, test in `all`).
