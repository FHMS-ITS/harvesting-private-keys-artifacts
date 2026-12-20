# cardano-extractor

Streaming Rust extractor that reads blocks (by default all the way to the tip,
volatile head included: `--immutable-lag 0`) from a synced
`cardano-node` over the node-to-node (n2n) mini-protocols (`pallas`), extracts
every attributable Ed25519 signature, verifies each against its exact signed
message, and submits them to `bn api` via gRPC `SubmitStream`.

`curve = EDWARDS25519`, `algo = EDDSA`, `source = "cardano"`.

Full design, message constructions, resume/validation contract, and the
connectivity runbook: **[docs/extractors/cardano.md](../../docs/extractors/cardano.md)**.

## Signatures extracted

- `tx_vkey` / `tx_bootstrap` — Shelley+ transaction witnesses (sign the tx body hash).
- `byron_tx` — Byron-era transaction witnesses (Byron *tagged* signed message).
- `byron_block` / `byron_dlgcert` — Byron main-block producer (delegate) signature and
  its heavyweight delegation-certificate (issuer) signature.
- `opcert` — block-header operational-certificate cold-key signature.
- `kes_leaf` — the leaf Ed25519 signature carved from the block header's Sum6Kes
  KES signature by sum-tree descent.

Every signature is verified with a from-scratch `s·B == R + e·A`; a verify
failure **halts** the pass (a synced node already verified every signature, so a
mismatch is a decode/message-construction bug, not bad data).

## Build & run

The `tonic-build` step needs `protoc` (set `PROTOC=` if it is not on `PATH`; the
repo's pixi env ships one at `.pixi/envs/default/bin/protoc`).

```sh
cargo build --release --manifest-path Cargo.toml
./target/release/cardano-extractor \
  --node-addr 127.0.0.1:3001 \
  --bn-api-url http://127.0.0.1:50051 \
  --once            # one pass to the immutable frontier; omit to poll forever
```

Key flags (`--help` for all, or the design doc for the full table): `--node-addr`,
`--bn-api-url`, `--state-dir`, `--resume {auto,none,rebuild}`, `--start-point`,
`--network-magic`, `--immutable-lag` (blocks behind tip, default 0 = to the tip),
`--submit-concurrency` (default 16), `--checkpoint-every`, `--max-sigs-per-key`,
`--once`, `--metrics-addr`.

`--metrics-addr "<host>:<port>"` (env `BN_METRICS_ADDR`; empty/unset = off) serves
a Prometheus `/metrics` endpoint exposing keys/s
(`rate(cardano_extractor_bundles_submitted_total[5m])`) and sigs/s
(`sum(rate(cardano_extractor_sigs_extracted_total[5m]))`). The `cardano-extractor`
service (its own compose project, `deploy/extractors/cardano/`) runs this and is scraped by the controller
Prometheus; see the design doc's Metrics section.

`--start-point "<slot>:<hash>"` (env `BN_EXTRACTOR_CARDANO_START_POINT`) sets an
explicit, **exclusive** resume anchor (the walk resumes at the block *after* it) and
overrides the anchor `--resume` resolved. Use it to skip an already-ingested prefix:
point it at the last already-ingested block — **at or below** the true stop (overlap
dedups, a point *above* it is a permanent gap). Derive the `(slot, hash)` for a
target block height from a Cardano explorer (e.g. Koios); a point off the node's
chain fails loud (`NoIntersection`). It is the point-addressed inverse of ethereum's
target-inclusive `--start-block`. See the design doc's Resume contract.

## Tests

```sh
PROTOC=/path/to/protoc cargo test --manifest-path Cargo.toml
```

Pure-logic tests pin what can be pinned offline: the Sum6Kes leaf descent against
cardano-base's own generated vectors, the Byron message byte layout, the CBOR
skimmer's verbatim `header_body` slicing, the wire-field byte order, and the
run-loop watermark/submit/fail-loud orchestration. Full block extraction is
validated at first real-node run (see the design doc's validation strategy).
