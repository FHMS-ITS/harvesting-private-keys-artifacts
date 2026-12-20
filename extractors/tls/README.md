# TLS extractor

Its own Go module — depending on the shared `extractors/producer` plumbing (retry,
sink seam, buffer, checkpoint, ECDSA decode, `msg_hash` helpers) via a `replace`
directive —
that extracts ECDSA signatures from `zgrab2` TLS-handshake scan output and submits
them to `bn api` as Bundles over gRPC (unary `SubmitBatch`). Offline batch over
static JSONL files.

Full architecture write-up: [`docs/extractors/tls.md`](../../docs/extractors/tls.md).

## Quick start

Prerequisite — register the source (once per controller deployment):

```sh
bn register-source --name tls --no-normalized \
  --description "ECDSA over P-256/P-384/P-521 from TLS handshakes"
```

Build:

```sh
go build -o tls_extractor ./...
```

Run over a glob of zgrab2 scan files:

```sh
./tls_extractor --input 'https-scan-*.jsonl' --api-addr bn-api:50051 --state-dir ./state
```

Flags (`./tls_extractor -h`):

| Flag | Default | Meaning |
|---|---|---|
| `--input` | — (required, repeatable) | `filepath.Glob` pattern of input JSONL files |
| `--api-addr` | — (required) | `bn api` gRPC endpoint `host:port` |
| `--state-dir` | "" (off) | checkpoint dir; a file is recorded once fully submitted, skipped on resume |
| `--max-sigs` | 10000 | flush a pubkey's Bundle once it reaches this many signatures |
| `--submit-deadline` | 30s | per-`SubmitBatch` call deadline |
| `--max-retries` | 5 | consecutive transient failures tolerated before halting |

## Tests

```sh
go test ./...
```

Wired into the repo gate as `pixi run tls-extractor-{build,vet,test}` (build +
vet in `check`, test in `all`). No network or fixtures required — the tests
generate signatures with the stdlib and synthesise zgrab2-shaped JSON.
