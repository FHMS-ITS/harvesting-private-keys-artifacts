# Bitcoin extractor

Standalone Rust crate that extracts ECDSA **and** BIP340 Schnorr signatures from
a full Bitcoin-family chain and streams them to `bn api` as Bundles over gRPC
(client-streaming `SubmitStream`). Full-chain, streaming producer — `block →
process_block → SubmitStream` — with no MongoDB or msgpack staging; working-set
state (UTXO snapshot, progress marker, orphan-diagnostic JSONL) is local.

Full architecture write-up: [`docs/extractors/bitcoin.md`](../../docs/extractors/bitcoin.md).

Coverage: secp256k1, all standard input types (P2PK, P2PKH, P2SH, P2WPKH,
P2WSH, P2TR key-path and script-path, bare multisig). One process drives one chain.

## Quick start

The chain is a validated `--source` enum over the supported fork table
(`bitcoin`, `litecoin`, `dogecoin`, `bitcoin-cash`, `bitcoin-sv`,
`bitcoin-gold`); register it first (these chains apply low-S, so `--normalized`):

```sh
bn register-source --name bitcoin --normalized \
  --description "ECDSA + Schnorr on secp256k1"

cargo build --release
./target/release/bitcoin_sig_extract \
  --source bitcoin \
  --rpc-url http://user:pass@bitcoind:8332 \
  --grpc-endpoint http://bn-api:50051
```

Key flags (`--help` for the full set): `--source` (chain, required),
`--rpc-url` (bitcoind JSON-RPC/REST, required), `--grpc-endpoint` (`bn api`,
required), `--checkpoint-every` (UTXO snapshot cadence, default `10000`),
`--resume` (`auto`|`none`|`rebuild`, default `auto`), `--output-dir` (local
state, default `./out`), `--start-height` (default `0`), `--end-height`
(default: RPC tip), `--batch-size` (block-fetch parallelism, default `256`).

## Tests

```sh
cargo test
```

Wired into the repo gate as `pixi run bitcoin-extractor-{build,clippy,test}`
(build + clippy in `check`, test in `all`). The tests need no node and no
Docker: they drive the extraction loop through a fake `BlockSource` and an
in-memory `SubmitSink`.
