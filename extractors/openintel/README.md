# openintel — passive DNSSEC signature extractor

A standalone Go module that reads a **local mirror** of OpenINTEL (Uni Twente)
forward-DNS (`fdns`) Parquet, reconstructs and **cryptographically verifies** every
ECC DNSSEC signature it can (ECDSA P-256/P-384, EdDSA Ed25519/Ed448), and submits
each verified `(pubkey, r, s, msg_hash)` to `bn api`'s `IngestService.SubmitStream`.
It is a **pure passive parser** — no active DNS crawling (that is the sibling
[`extractors/dnssec/`](../dnssec/) crawler). Signatures land under the existing
`dnssec` source; the store then handles dedup and nonce-reuse recovery, and HNP
scheduling once attack targeting is enabled for the source (`bn target enable`).

Design rationale and the mathematical justification for the verify gate are in
the [OpenINTEL extractor doc](../../docs/extractors/openintel.md); the submit
contract shared by all extractors is in the
[extractors overview](../../docs/extractors/overview.md).

## Quick start

The `dnssec` source must exist before submitting (idempotent, orientation is
raw — see the overview):

```sh
bn register-source --name dnssec --no-normalized \
  --description "ECDSA RRSIG over P-256 / P-384; EdDSA over Ed25519 / Ed448"
```

The extractor does **not** download — an external mirror step owns that. This
decouples "fetch the bytes once" from "extract, possibly repeatedly" (re-running
after adding record types re-reads the same mirror, no re-download).

**Step 1 — mirror the bucket to local disk.** `mc mirror` and `aws s3 sync` are
both incremental on re-run, so a cron'd mirror keeps the cache fresh cheaply:

```sh
mc mirror openintel/<bucket> /mirror/openintel        # or: aws s3 sync s3://<bucket> /mirror/openintel
```

**Step 2 — extract.** Dry-run first (parses and verifies, submits nothing, prints
the run summary):

```sh
openintel run --data-dir /mirror/openintel --dry-run
```

Live run submitting to an ingest controller, 8 verify workers:

```sh
openintel run --data-dir /mirror/openintel --api-addr controller.internal:50051 -j 8
```

**Scaling is in-process (`-j` / `--parallelism`).** Verify runs through the
reentrant `dns.RRSIG.VerifyCollect` (no process-global), so N worker goroutines
each verify a whole date-partition concurrently — each owns its own engine,
submitter, and gRPC SubmitStream. `-j` is **RAM-bounded, not core-bounded**: a
worker holds one part file's RRset map (~9.6 GiB live heap / ~22 GiB process RSS
measured on the largest czds file) while verifying, so budget ~10–22 GiB resident
per worker and set `-j` from available memory. `-j 1`
(the default) is byte-identical to a serial run. Multi-process sharding over
disjoint `--data-dir` subtrees still works and composes with `-j`. On top of
that, dedup-before-verify skips byte-identical repeated RRSIGs; dedup is
per-worker, so the run summary's Submitted/Deduped split may shift with `-j`
while the set of stored signatures stays identical (the store's PRIMARY KEY
collapses cross-worker repeats).

## Flags

`openintel run` — required flags error loudly if missing (no guessed defaults).

| Flag | Required | Default | Meaning |
|---|---|---|---|
| `--data-dir` | yes | — | Root of the mirrored `fdns` Parquet, walked recursively for `*.parquet`. |
| `--api-addr` | unless `--dry-run` | — | `bn` ingest gRPC address `host:port`. |
| `--parallelism`, `-j` | no | `1` | Concurrent verify workers, one date-partition each. RAM-bounded — budget ~10–22 GiB resident per worker. `1` is byte-identical to serial. |
| `--algos` | no | `ecdsa,eddsa` | Comma-separated DNSSEC algorithm families to verify+submit: `ecdsa` (13/14), `eddsa` (15/16). An out-of-scope RRSIG is never collected, verified, counted, or submitted — so `--algos eddsa` skips the dominant ECDSA verify cost. Use it to re-extract EdDSA without re-verifying/re-submitting already-stored ECDSA. Unknown/empty fails loud. |
| `--state-dir` | no | `openintel-state` | Per-file done-marker dir (keyed by relative path + size + modtime) for resume. Clear it to force a full re-extract. |
| `--dry-run` | no | off | Run the full parse → verify pipeline but submit nothing; print only the summary. `--api-addr` is not required. |
| `--max-bundles-per-sec` | no | unset (uncapped) | Optional, default-off submit **flood governor**: zero-burst cap in Bundles/sec (one Bundle = one `sig.ingest` publish), global per process. A provided value must be finite and `> 0` (fails loud otherwise). Size **above** the ingest drain; see [Sizing the bundle flood governor](../../docs/extractors/solana.md#sizing-the-bundle-flood-governor). Live runs only. |
| `--metrics-addr` | no | off | `host:port` (e.g. `0.0.0.0:9100`) to serve Prometheus `/metrics` (sigs/s, keys/s, shared-pot health). Bound at startup (fails loud on a bad addr). Live runs only. |
| `--summary-json` | no | off | Also write the run summary as JSON (`total_ecc_rrsig`, `submitted`, `deduped`, `dropped_by_reason`, `submitted_by_algo`) to this path; fails the run if the drop invariant is broken. |

`--data-dir` must exist and be a directory. Every Parquet file it walks must
carry the `fdns` schema (`response_type`, `rrsig_signature`, and the DNSKEY
public-key columns); a file missing them — e.g. the `rrsig_observations_summary`
dataset, which is RRSIG-RDATA-only with no `response_type` — **fails the run
loudly** at open rather than being silently read as zero signatures and marked
done. Point `--data-dir` at an `fdns`-only subtree if the mirror holds other
datasets. The aggregate **shared-pot** governor
is env-only: `BN_EXTRACTOR_SHARED_POT_URL` (`redis://shared-pot:6379`) +
`BN_EXTRACTOR_SHARED_POT_FAIL_MODE` (`closed` default / `open`) — see
[Sizing the shared pot](../../docs/extractors/solana.md#sizing-the-shared-pot).

## Resume & lifecycle

Each part file is verified, submitted, **server-confirmed**, and marked done in
`--state-dir` — in that order. The confirm step is a per-file sink checkpoint:
because `bn api`'s `SubmitStream` is client-streaming and only reports per-bundle
acceptance/rejection at stream close, the extractor ends the file's stream and
checks the server verdict before writing the marker. A marker therefore means
the server **accepted** the file's signatures, not merely that they were sent —
a rejected file fails the run loudly and is **not** marked done, so it is
retried rather than silently lost. **Input files are never deleted**: the mirror
is authoritative, so the extractor only reads it. The done-marker records the
file's relative path plus its size and modtime, so a re-run skips files that are
unchanged and **reprocesses** a file the mirror re-copied (an updated object →
new size/modtime). A crash before the marker is written just re-processes that
file next run (the store is idempotent). **To force a full re-extract** — e.g.
after adding NSEC/NSEC3 support, or to re-extract a newly-supported algorithm
family with `--algos` — clear `--state-dir`.

## Run summary & the drop invariant

Every run (and every `--dry-run`) ends with a deterministic summary: total ECC
RRSIGs seen, submitted (broken down by algorithm and covered type), deduped, and
dropped (broken down by typed reason, e.g. `no-dnskey-at-signer`, `keytag-miss`,
`verify-failed`, `deferred-nsec3`). The summary asserts the invariant
`submitted + deduped + dropped == total`; a violation means a signature silently
vanished and is reported loudly. Benign drops (uncaptured ZSK, deferred
NSEC/NSEC3) are expected — the counts say whether a deferred type is worth adding.

## Testing

The pipeline tests have **no network or full-file dependency** — they run the whole
pipeline (temp `--data-dir` → streaming read → RRset reconstruct → verify →
Bundle → recording sink) against the `testdata_small.parquet` fixture: author-generated
zones under `ae-test.` (the E1 sample
`artifact/samples/e1/dnssec/date=2026-01-05/part-00000.parquet`, sorted by `query_name`),
laid out under `year=/month=/day=/` subtrees like a real mirror. The `pace`
package's Redis store tests start a `redis:7-alpine` container via
testcontainers, so `./...` needs Docker:

```sh
go -C extractors/openintel test ./...      # or: pixi run openintel-extractor-test
```

For an end-to-end read against real data, mirror a day or two and `--dry-run` it
on an operator shell (nothing submitted):

```sh
mc mirror openintel/<bucket>/<one-day-prefix> /mirror/openintel-sample
openintel run --data-dir /mirror/openintel-sample --dry-run
```

## Module gate

```sh
pixi run openintel-extractor-build   # go build ./...
pixi run openintel-extractor-vet     # go vet ./...
pixi run openintel-extractor-test    # go test ./...
```

These are wired into `pixi run check` (build + vet) and `pixi run all` (test)
alongside every other extractor.
