# DNSSEC extractor

> **Deprecated — do not deploy.** Superseded by the [OpenINTEL extractor](openintel.md).
> Its EdDSA signatures are rejected at ingest: `convertEdDSA` omits `eddsa_nonce_hash`
> and the `m` metadata, both required for every EdDSA signature.

Go crawler driving DNSSEC-validating recursive lookups over a vendored
`zmap/zdns` + `zmap/dns` stack. The patched `zmap/dns` exposes a typed
`SigSink` channel; every successful ECDSA or EdDSA `RRSIG.Verify` pushes one
`SigResult` onto it, and a single submitter goroutine converts, buffers, and
streams Bundles into `bn api`'s `IngestService` — the one contract every
extractor submits through ([extractors overview](overview.md)). Streaming-only
(`RRSIG.Verify → SigSink → SubmitStream`); working-set state (input chunk file,
rolling line-index checkpoint) is local. The vendored patches are in
[`PATCHES.md`](../../extractors/dnssec/PATCHES.md).

Supported algorithms: ECDSA on P-256 (`ECDSAP256SHA256`, DNSSEC algorithm 13)
and P-384 (`ECDSAP384SHA384`, alg 14) per RFC 6605; Ed25519 (alg 15) and Ed448
(alg 16) per RFC 8080.
Other DNSSEC algorithms (RSA, …) are skipped at the patched-lib level.

EdDSA threat-model note: standard RFC 8032 EdDSA derives the nonce
deterministically and is **immune** to the biased/reused-nonce attack; only
randomized / hedged / faulty-RNG / fault-injection signers are recoverable.
Collecting Ed25519/Ed448 RRSIGs is therefore a yield bet — most
will be deterministic and unattackable — and the value is in surfacing the
misbehaving signers, not in the bulk.

## How the bytes flow

Code lives in [`extractors/dnssec/crawler/`](../../extractors/dnssec/crawler/)
over [`vendored/{dns,zdns}/`](../../extractors/dnssec/vendored/). Input is an
offline-chunked domain list (one per line); output is every verified ECDSA or
EdDSA signature streamed to `bn api`, buffered per-pubkey before submit.

Per-domain flow inside `crawl`:

1. `IterativeLookup(DNSKEY)` for the zone; skip if no target DNSSEC algorithm
   (ECDSA P-256/P-384 or Ed25519/Ed448) is published.
2. `IterativeLookup(A)` for the zone apex, then for **10 random subdomains**
   (`labLen ∈ [8, 12]`) to force NSEC/NSEC3 responses whose RRSIGs land in
   `Verify`.
3. Each successful `RRSIG.Verify` (the patched ECDSA / EdDSA branch) pushes one
   `dns.SigResult` onto the channel held in `dns.SigSink`.

Per-`SigResult` flow inside the submitter goroutine:

1. `ConvertSigResult` dispatches on the DNSSEC algorithm: ECDSA (13/14)
   validates curve / pubkey shape / hash + r/s width and SEC1-compresses the
   raw `X‖Y` pubkey; EdDSA (15/16) width-validates the already-encoded
   `R_enc`/`s`/`e` and takes the RFC 8032 pubkey `A_enc` verbatim (no
   compression). Either way it assembles a `sigEntry` (Bundle header + one
   `Signature`).
2. `PubkeyBuffer.Add` buffers by stringified pubkey, flushing on size
   (`--bundle-max-sigs`, default 128), idle (`--bundle-idle`, default 5s), or
   channel close.
3. A flushed Bundle goes out on the open `SubmitStream` via `GrpcSubmitSink`,
   per-send deadline `--grpc-submit-timeout` (default 60s).

## Subcommands

```
dnssec_crawler scan  --input chunk.txt [--output scan.jsonl]
dnssec_crawler crawl --input chunk.txt --state-dir DIR --api-addr HOST:PORT
```

### `scan`

One DNSKEY query per domain, emitting one JSONL line per domain to stdout
(or `--output`) with the algorithm distribution and request-trace counters:

```json
{"domain":"iana.org","key_types":["ECDSAP256SHA256"],"requests_made":4,"cached_requests":1,"scan_date":1700000000}
```

No gRPC, no validation-chain walking. `key_types` reports every published
DNSKEY algorithm (it is not ECDSA-filtered), so the same scan output also
surfaces Ed25519/Ed448 zones — filter the JSONL for the algorithms you want
(`ECDSAP256SHA256`/`ECDSAP384SHA384` and/or `ED25519`/`ED448`). Pre-filters a
1B-domain list to the target subset before paying the crawl cost: roughly
`50ms × 1B ≈ 14k host-hours` for the scan plus `100ms × 12 queries ×
ECDSA-positive ≈ 3.3k host-hours` for the crawl — about half the load (fleet and
authoritative servers both) of running `crawl` unconditionally.

### `crawl`

Full collection + gRPC submit. Operator prerequisite — register the source
(`normalized = false`):

```sh
bn register-source --name dnssec --no-normalized
```

Then per chunk:

```sh
dnssec_crawler crawl \
  --input  chunks/chunk.aa \
  --state-dir state/chunk.aa \
  --api-addr controller.internal:50051
```

Tunable: `--concurrency` (default 1000), `--bundle-max-sigs`, `--bundle-idle`,
`--grpc-submit-timeout`, `--checkpoint-every`, `--sigsink-buffer`
(`dnssec_crawler crawl -h` for the full list).

## Bundle shape

Wire format and the universal producer rules (registered `source`, per-algo
field meanings) live in the [extractors overview](overview.md); enum spellings
in the [constants reference](../reference/constants.md). The dnssec-specific
field values, by algorithm:

| Bundle field | ECDSA (alg 13/14) | EdDSA (alg 15/16) |
|---|---|---|
| `pubkey` | DNSKEY raw `X‖Y` → SEC1-compressed (33 B P-256, 49 B P-384) by [`CompressPublicKey`](../../extractors/dnssec/crawler/pubkey.go) | RFC 8032 `A_enc` verbatim (32 B Ed25519, 57 B Ed448), no compression |
| `curve` | `CURVE_SECP256R1` / `CURVE_SECP384R1` | `CURVE_EDWARDS25519` / `CURVE_EDWARDS448` |
| `algo`  | `ALGO_ECDSA` | `ALGO_EDDSA` |
| `source` | `"dnssec"`, `normalized = false` | same |
| `pubkey_metadata` | `{zone, flags, algorithm: "13"/"14"}` | `{zone, flags, algorithm: "15"/"16"}` |
| `signatures[].msg_hash` | computed RFC 4034 RRSIG digest | challenge `e = H(R_enc‖A_enc‖M) mod L`, big-endian |
| `signatures[].r` | RRSIG signature buffer first half (`R.x`) | `R_enc` nonce point, raw RFC 8032 bytes |
| `signatures[].s` | RRSIG signature buffer second half | EdDSA scalar `s`, byte-reversed LE→big-endian |
| `signatures[].metadata` | empty — per-sig metadata is omitted to keep wire bytes lean at the 50B-signature scale of the corpus | same |

The EdDSA `R_enc`/`s`/`e` encoding (R_enc raw, the two scalars big-endian at
the curve width) is computed in the patched `RRSIG.Verify` — see
[`PATCHES.md`](../../extractors/dnssec/PATCHES.md). EdDSA is
`normalized = false`: no low-s / even-Y fold (EdDSA `A_enc` has no parity
convention).

## RFC 6605 normalisation

RFC 6605 pairs each curve with a matching-width hash: ECDSAP256SHA256 is
SHA-256 (32 B) on P-256 (qlen 32 B), ECDSAP384SHA384 is SHA-384 (48 B) on P-384
(qlen 48 B). With `hashlen == qlen` in both cases the producer-side `bits2int`
width-normalisation ([Mathematical facts](../math.md)) is the identity — the
digest reaches the wire as-is. The extractor still asserts the width
(`ValidateMsgHashWidth`) and refuses to submit on mismatch, which would signal a
real fault (wrong curve, upstream truncation, DNSKEY/RRSIG algo confusion).

## Scale and chunking

The corpus is ~10⁹ domains. One crawler instance on one chunk file with
`--concurrency 1000` processes ~10 domains/second at the DNS layer (a 1M-domain
chunk takes ~28 host-hours). A 1B-domain run is `N chunks × M hosts` parallel:

```sh
split -l 1000000 domains.txt chunks/chunk.
for chunk in chunks/chunk.*; do
  dnssec_crawler crawl \
    --input "$chunk" \
    --state-dir "state/$(basename "$chunk")" \
    --api-addr controller.internal:50051 &
done
wait
```

Cross-chunk overlap (the same DNSKEY signing different zones in different
chunks) is absorbed structurally by the store's dedup PK — the extractor never
dedups ([extractors overview](overview.md)).

### Progress / resume

Each crawler instance owns `--state-dir/progress.json`:

```json
{"version":1,"input_hash":"<sha256 hex of the chunk file>","next_line":42000,"updated_at":1700000000000000000}
```

Rewritten atomically (`O_CREATE → write → fsync → rename`) every
`--checkpoint-every` domains (default 1000) and once on exit. Resume refuses to
start if `input_hash` differs from the current chunk's SHA-256 — the operator
must align the input file or clear `--state-dir`. The per-line index is valid
because the chunk is read sequentially and byte-stable for the run's life.

## Patched DNSSEC stack

Patches against pristine upstream:

- `vendored/dns/sigsink.go` — new file: `SigResult` type (with the `Algo`
  dispatch field) + `SigSink` package var.
- `vendored/dns/eddsa.go` — new file: the EdDSA challenge `e`, the bn wire
  encoding (`eddsaSigWire`), and the Ed448 key decode + verify (circl).
- `vendored/dns/dnssec.go` — the `RRSIG.Verify` ECDSA branch and the combined
  Ed25519/Ed448 branch push a `SigResult` onto `SigSink` just before the verify
  check; `ED448` added to `AlgorithmToHash`.
- `vendored/dns/go.mod` — `cloudflare/circl` (Ed448 verify) + `x/crypto`
  (SHAKE256); `go` directive stays 1.23.
- `vendored/zdns/src/zdns/dnssec.go` — always validate the Additional +
  Authority sections (upstream guarded them behind `!msg.Authoritative`).
- `vendored/zdns/src/zdns/lookup.go` — DNSSEC-validate NXDOMAIN responses too,
  so NSEC/NSEC3 RRSIGs reach `Verify`.

Full diff and upstream commit pins: [`PATCHES.md`](../../extractors/dnssec/PATCHES.md).

## Error handling

- **Per-domain DNS error** (resolver failure, network timeout, malformed
  response): logged as a structured warning, skipped, progress advances.
  Re-crawling later is safe — the store's dedup PK makes ingest idempotent.
- **Per-signature conversion error** (bad base64 pubkey, off-curve point, width
  mismatch): logged, the signature dropped; the domain is not failed, so other
  valid signatures from the same burst still flow.
- **Transient gRPC submit error** (`UNAVAILABLE`, `DEADLINE_EXCEEDED`,
  `RESOURCE_EXHAUSTED`, `ABORTED`, or any non-gRPC error like a half-closed
  stream): the broken stream is dropped, a new `SubmitStream` opened, and the
  same `SubmitRequest` re-sent after exponential backoff (100ms, 200ms, …,
  capped at 30s). After `--reconnect-max-retries` consecutive transient
  failures (default 10) the crawler halts with the last error.
- **Fatal gRPC submit error** (`INVALID_ARGUMENT`, `PERMISSION_DENIED`,
  `UNAUTHENTICATED`, `NOT_FOUND`, …): the crawler halts immediately, no retry —
  these signal a caller-side bug (bad bundle shape, missing source registration,
  wrong endpoint) that retry cannot fix.
- **`progress.json` write failure**: halts the run; a silent checkpoint loss
  would mean stale offsets on the next resume.

## Testing

- **Unit tests** cover the bug-prone boundaries: pubkey encoding, curve
  mapping, msg_hash width, the `SigResult → sigEntry` converter, the
  `PubkeyBuffer` flush policy, `progress.json` round-trip + input-hash refusal,
  the gRPC retry classifier + backoff, the reconnect happy/exhaust/fatal paths
  against a fake stream factory, and the scan-line JSON shape.

  ```sh
  cd extractors/dnssec/crawler && go test ./...
  ```

- **Integration smoke** (opt-in) exercises the full path against a real DNSSEC
  zone: an in-process gRPC server on `127.0.0.1:0`, `runCrawl` against
  `iana.org` (falling back to `internetsociety.org`, then `cloudflare.com`),
  asserting on the captured Bundles. Requires UDP/53 egress. Excluded from
  `pixi run check` — CI lacks egress and zone algorithm rotation would flake it.

  ```sh
  cd extractors/dnssec/crawler && go test -tags=integration ./... -count=1 -v
  ```
