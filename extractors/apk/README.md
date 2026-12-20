# APK extractor (DEPRECATED)

> **DEPRECATED.** No longer part of the active extractor set; retained for
> reference but unmaintained.

Standalone Rust crate that extracts ECDSA signatures from Android APK signing
blocks and submits them to `bn api` as Bundles over gRPC (unary `SubmitBatch`).
Offline batch over a corpus of `.apk` files.

Full architecture write-up: [`docs/extractors/apk.md`](../../docs/extractors/apk.md).

Coverage: **v1 (JAR / PKCS#7)** and **APK Signature Scheme v2 / v3 / v3.1**.

## Quick start

```sh
bn register-source --name apk --no-normalized \
  --description "ECDSA from Android APK signing blocks (v2/v3)"

cargo build --release
./target/release/apk-extractor --input 'apks/**/*.apk' --api-addr http://bn-api:50051
```

Flags (`--help`):

| Flag | Default | Meaning |
|---|---|---|
| `--input` | — (required, repeatable) | glob of input `.apk` files |
| `--api-addr` | — (required) | `bn api` gRPC endpoint `http://host:port` |
| `--source` | `apk` | registered bn.sources name |
| `--submit-timeout-secs` | 30 | per-`SubmitBatch` call timeout |

## Tests

```sh
cargo test
```

Wired into the repo gate as `pixi run apk-extractor-{build,clippy,test}` (build
+ clippy in `check`, test in `all`). The integration tests run against the
committed fixtures in `tests/fixtures/` — a real ECDSA-signed APK round-trips
to verified signatures at the validator widths, an RSA-only APK yields none,
and a non-ZIP fails loud.
