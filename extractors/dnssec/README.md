# DNSSEC extractor (DEPRECATED)

> **DEPRECATED — do not deploy.** Superseded by the OpenINTEL passive DNSSEC
> extractor ([`extractors/openintel`](../openintel/README.md)), which is the
> active DNSSEC signature source. This active crawler is unmaintained. It also
> carries a known defect the openintel path fixed but this one did not: its
> `convertEdDSA` omits `eddsa_nonce_hash` and the `m` metadata, both of which the ingest
> validator requires for every EdDSA signature, so any DNSSEC EdDSA it submits
> is rejected at ingest and silently lost. It is kept only for the vendored
> `zmap/dns` + `zmap/zdns` patch under `vendored/`, which openintel shares.

Go crawler that drives DNSSEC-validating recursive lookups, collects
every successful ECDSA (P-256/P-384, RFC 6605) or EdDSA (Ed25519/Ed448,
RFC 8080) `RRSIG.Verify`, and streams Bundles to `bn api`.

Full architecture write-up:
[`docs/extractors/dnssec.md`](../../docs/extractors/dnssec.md).
Patch diff against pristine `zmap/dns` + `zmap/zdns`:
[`PATCHES.md`](PATCHES.md).

## Quick start

Prerequisite — register the source (once per controller deployment):

```sh
bn register-source --name dnssec --no-normalized
```

Build the crawler:

```sh
cd crawler && go build -o dnssec_crawler ./...
```

Pre-filter your domain list (optional but recommended at scale):

```sh
./dnssec_crawler scan --input domains.txt --output scan.jsonl
# ECDSA targets:
jq -r 'select(.key_types | any(. == "ECDSAP256SHA256" or . == "ECDSAP384SHA384")) | .domain' \
  < scan.jsonl > targets.txt
# EdDSA targets (or combine into one filter):
jq -r 'select(.key_types | any(. == "ED25519" or . == "ED448")) | .domain' \
  < scan.jsonl >> targets.txt
```

Chunk it for horizontal parallelism:

```sh
mkdir -p chunks state
split -l 1000000 targets.txt chunks/chunk.
```

Crawl each chunk (one process per chunk, scale across hosts as needed):

```sh
for chunk in chunks/chunk.*; do
  ./dnssec_crawler crawl \
    --input  "$chunk" \
    --state-dir "state/$(basename "$chunk")" \
    --api-addr controller.internal:50051 &
done
wait
```

## Subcommand flag reference

```
./dnssec_crawler scan -h
./dnssec_crawler crawl -h
```

## Layout

| Path | Purpose |
|---|---|
| `crawler/`  | Go module — main binary + tested helpers |
| `vendored/dns/`  | `zmap/dns` v1.1.68 + patch (`SigSink` seam + EdDSA challenge/encoding + Ed448 verify) |
| `vendored/zdns/` | `zmap/zdns` v2.0.4 + a ≈4-LOC patch (widen DNSSEC validation surface) |
| `PATCHES.md` | Upstream pins + the exact diff |
