# PyPI extractor (DEPRECATED)

> **DEPRECATED.** No longer part of the active extractor set; retained for
> reference but unmaintained.

Its own Go module — depending on the shared `extractors/producer` plumbing (retry,
sink seam, buffer, checkpoint, ECDSA decode, `msg_hash` helpers) via a `replace`
directive —
that crawls the PyPI Simple index for PEP 740 Sigstore attestations, recovers and
verifies their ECDSA signatures, and submits them to `bn api` as Bundles over gRPC
(unary `SubmitBatch`).

Full architecture write-up: [`docs/extractors/pypi.md`](../../docs/extractors/pypi.md).

## Quick start

Register the source (once per controller deployment):

```sh
bn register-source --name pypi --no-normalized \
  --description "ECDSA from PyPI PEP 740 Sigstore attestations"
```

Build and run:

```sh
go build -o pypi_extractor ./...
./pypi_extractor --index-url https://pypi.org --api-addr bn-api:50051 --state-dir ./state
```

Flags (`./pypi_extractor -h`):

| Flag | Default | Meaning |
|---|---|---|
| `--index-url` | `https://pypi.org` | PyPI Simple index base URL |
| `--api-addr` | — (required) | `bn api` gRPC endpoint `host:port` |
| `--state-dir` | "" (off) | checkpoint dir; resume past the last completed project |
| `--rate-limit` | 100ms | minimum delay between HTTP requests |
| `--http-timeout` | 30s | per-request HTTP timeout |
| `--max-sigs` | 10000 | flush a pubkey's Bundle once it reaches this many signatures |
| `--submit-deadline` | 30s | per-`SubmitBatch` call deadline |
| `--max-retries` | 5 | consecutive transient failures tolerated before halting |

## Tests

```sh
go test ./...
```

Wired into the repo gate as `pixi run pypi-extractor-{build,vet,test}` (build +
vet in `check`, test in `all`). No network or fixtures required — the crawl is
tested against an `httptest` server serving synthetic attestations generated
with the stdlib, and the PAE pre-image is pinned by a golden test.
