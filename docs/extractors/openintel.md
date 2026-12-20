# OpenINTEL extractor

Go module that turns the OpenINTEL (Uni Twente) forward-DNS (`fdns`) Parquet
archive into attack material. It reads a **local mirror** of the Parquet (an
external `mc mirror` / `aws s3 sync` step owns downloading), reconstructs each
signed RRset, cryptographically verifies every ECC DNSSEC signature it can
(ECDSA P-256/P-384, EdDSA Ed25519/Ed448), and streams the verified
`(pubkey, r, s, msg_hash)` triples into `bn api`'s `IngestService` — the one
contract every extractor submits through ([extractors overview](overview.md)).

It is a **pure passive Parquet parser** with no active DNS crawling; the active
crawler is the sibling [DNSSEC extractor](dnssec.md). Both submit under the same
`dnssec` source — there
is no separate source registration and no per-signature provenance separating the
passive archive from the active crawl.

Operational detail — the mirror-then-extract workflow, the full flag reference,
resume/lifecycle semantics, and testing — lives in the module
[`README.md`](../../extractors/openintel/README.md). This page is the design
orientation.

The extractor is **local-only**: downloading, bucket layout, credentials, and
endpoint all live in the external mirror step. The design is cache-and-reprocess
— mirror once, extract as many times as needed (e.g. re-run after adding record
types) with no re-download.

## How the bytes flow

Code lives in [`extractors/openintel/`](../../extractors/openintel/), an
independent Go module (own `go.mod`) that shares the crawler's vendored, patched
`zmap/dns` via a `replace` path and **duplicates** the `convert`/`sink` helpers
(deliberate independence over DRY — the crawler stays untouched).

Files are grouped by **partition directory** (each file's parent directory, one
date, e.g. `year=…/month=…/day=…/`); each group is processed
as a unit — a DNSKEY pre-pass over the whole partition, then a per-file verify:

1. **Read** `*.parquet` from `--data-dir` (walked recursively, sorted). The mirror
   step put them there; the extractor never fetches.
2. **DNSKEY pre-pass** over *all* the partition's part files builds a
   partition-wide index (`owner → [pubkeys]`), reading only the DNSKEY columns
   (cheap projection). This must span the whole date: czds splits a date into
   several part files that separate the DNSKEY measurement rows from the records
   they sign, so a per-file index would drop those RRSIGs as
   `no-dnskey-at-signer` (empirically ~18% of czds RRSIGs).
3. **Verify pass**, per part file: stream every row once, group each record into
   its RRset keyed by `(query_name, response_name, type)`, collect the ECC
   RRSIGs, then verify each against the partition DNSKEY index. Key tags are a
   16-bit checksum, **not** unique, so *every* distinct DNSKEY sharing the RRSIG's
   key tag is tried — not just the first (a collision otherwise verify-fails
   against the wrong key and drops the true signer's whole set; ~1e-5 of czds
   owners). RFC 6605 mandates a fixed-width `R‖S`, but czds sometimes ships a blob
   with a leading zero byte stripped from R **or** S, and the length alone can't
   say which, so a short (`q < len < 2q`) blob is tried under both the R-pad and
   S-pad reading. The crypto gate — not a guess — picks the unique verifier (two
   verifying is a ~2⁻²⁵⁶ coincidence and fails loud); the emitted `dns.SigResult`
   becomes a `Bundle`. Grouping is whole-**file**, **not** per contiguous
   `query_name` run: OpenINTEL part files are frequently ordered by
   `response_type`, which scatters a name's records and the RRSIGs covering them
   — relying on row contiguity silently drops the bulk of signatures (~70% on
   such files). Failures are counted by typed drop reason.
4. **Mark done** (keyed by the file's relative path + size + modtime) and move
   on — the input file is **left in place** (the mirror is authoritative). A
   re-mirrored file (new size/modtime) reprocesses; clearing `--state-dir`
   forces a full re-extract.

Memory is bounded by one part file's rows (RRsets + RRSIGs held until that file is
verified, then freed) plus the small partition-wide DNSKEY index — **not** a whole
date's records, and not a single `query_name` block: a deliberate trade of memory
for order-independent, cross-part-file correctness. On top of that, each worker's
dedup set (below) keeps one 16-byte key per submitted RRSIG for the whole run; it
is never reset between partitions.

## The verify gate is the backbone

Only cryptographically-verified signatures reach ingest. A wrong RRset
reconstruction produces a wrong `msg_hash`, which would poison the lattice — so
`RRSIG.Verify` is mandatory, not optional. OpenINTEL's `ad_flag` is **not** a
substitute: it proves OpenINTEL validated the response, not that our digest
reconstruction matches. Every ECC RRSIG seen is accounted for exactly once as a
submission, a dedup skip, or a typed drop, and the run summary asserts that
invariant loudly (a violation means a signature silently vanished).

A pubkey-column gotcha carried over from the feasibility spike: ECDSA public-key
points live in the misleadingly-named `dnskey_pk_eccgost_x` / `_y` columns
(`dnskey_pk_wire` is empty), so the ECDSA pubkey wire is `X‖Y` from those; the
EdDSA pubkey is `dnskey_pk_eddsa_a`.

## Supported algorithms & record types

ECDSA P-256 (alg 13) and P-384 (alg 14) per RFC 6605; Ed25519 (alg 15) and Ed448
(alg 16) per RFC 8080. The **EdDSA threat-model** caveat applies: standard RFC
8032 EdDSA derives its nonce deterministically and is immune to the
biased/reused-nonce attack — only randomized / hedged / faulty-RNG / fault
signers are recoverable, so collecting EdDSA RRSIGs is a yield bet on surfacing
misbehaving signers.
Each EdDSA signature carries the k=h *dropped-prefix* nonce candidate on
`eddsa_nonce_hash` — `SHA512(M) mod L` for Ed25519, `SHAKE256(M, 114) mod L` for
Ed448 (M hashed alone, no dom4) — the value a signer that drops its secret
prefix would use as its nonce; the ingest validator requires it at the encoding
width for every EdDSA signature and the trivial-nonce check screens it (a wrong
candidate can only yield a false negative — recovery is verify-gated).

The v1 record-type set (≈90% of ECC sigs) is
`SOA A AAAA NS MX CNAME DNSKEY DS CDS CDNSKEY NSEC3PARAM CAA TXT`. `NSEC` and
`NSEC3` (type-bitmap wire) are **deferred** and counted as typed drops; the
drop-counter decides whether they are worth adding.

## Scaling

Verify runs through the reentrant `dns.RRSIG.VerifyCollect` — it returns the
per-signature `SigResult` inline instead of the vendored process-global
`dns.SigSink` channel — so the run parallelises in-process across `-j` workers.
Each worker owns its own engine (private DNSKEY index, dedup set, and stats),
submitter, and gRPC SubmitStream, and pulls a whole date-partition (the
DNSKEY-index scope) at a time off a shared queue; per-worker `Stats` are
summed on return. (The many-producer/one-drain `SigSink` path still exists and is
used by the separate `dnssec` crawler — now **deprecated** in favor of this
extractor, the active DNSSEC source; see its README — but the two share the
vendored `zmap/dns` verify seam.)

`-j` is **RAM-bounded, not core-bounded**: a worker holds one part file's RRset
map (~9.6 GiB live heap / ~22 GiB process RSS measured on the largest czds file —
the Go allocator holds ~2.3× the live heap after the churn of ~8M RRset inserts)
while verifying, so peak ≈ `-j × ~22 GiB` RSS. Set it from available memory
(budget ~10–22 GiB per worker; a 2 TB box runs the full 577-partition backfill at
high `-j` in hours). `-j 1` is byte-identical to a serial run. Multi-process
sharding over disjoint `--data-dir` subtrees still works and composes with `-j`.

Dedup-before-verify skips byte-identical repeated RRSIGs keyed by
`(signer, key_tag, signature)` (a ~5–10× cut across snapshots). It is **per
worker**: the store's PRIMARY KEY `(key_id, r, msg_hash)` is the authoritative
dedup, so a signature seen by two workers is submitted twice and collapsed by the
store — the set of stored signatures is identical to a serial run at any `-j`,
while the run summary's Submitted/Deduped split (and `TotalECCRRSIG`/drops stay
serial-identical) may shift with `-j`. Mirroring the archive is the real long
pole, and it runs out of band (`mc mirror` / `aws s3 sync`, incremental on
re-run).

## Submit-rate flood governor

openintel is a **bulk backfill producer** — a full run over the czds mirror at
high `-j` emits hundreds of thousands of Bundles/sec, far above the ingest
worker's drain — so it carries the same **optional, default-off** flood valve as
the streaming extractors. It shares the Go twin of the Rust `extractor-ratelimit`
crate ([`extractors/openintel/pace`](../../extractors/openintel/pace/)), so the
two knobs and their doctrine are identical:

- **`--max-bundles-per-sec R`** — a per-process **zero-burst** ceiling. One token =
  one `Bundle` on the wire = one `sig.ingest` publish, charged once per Bundle
  submit. It is **global per process** (shared by every `-j` worker), so it is NOT
  multiplied by parallelism. A value the operator passes must be finite and `> 0`
  (a bad value fails loud, never silently uncaps); unset ⇒ uncapped.
- **`BN_EXTRACTOR_SHARED_POT_URL`** (`redis://shared-pot:6379`) — the **aggregate**
  cap across *all* joined extractors (one Redis token bucket; the rate is seeded
  into the pot, never carried by the producer). Fail mode via
  `BN_EXTRACTOR_SHARED_POT_FAIL_MODE` (default `closed` = pause on a pot outage,
  never re-flood; `open` = keep going uncapped — pair with a
  `--max-bundles-per-sec` floor). When both are set the effective ceiling is the
  **min** of the two.

**Size both strictly ABOVE the ingest drain, never below** — they are a valve for
a backfill that would otherwise flood `sig.ingest`, not a steady-state throttle.
The North Star is a saturated fleet: if a backfill wants more than one ingest
worker can drain, **scale the ingest worker, do not lower the cap.** The full
sizing doctrine is identical for every extractor and lives on the solana page —
read it before setting either knob:
[Sizing the bundle flood governor](solana.md#sizing-the-bundle-flood-governor) and
[Sizing the shared pot](solana.md#sizing-the-shared-pot).

## Metrics

`--metrics-addr host:port` (e.g. `0.0.0.0:9100`; live runs only) serves Prometheus
`/metrics` for the Extractors dashboard: `openintel_extractor_signatures_submitted_total`
(sigs/s) and `openintel_extractor_bundles_submitted_total` (keys/s), plus
`openintel_extractor_shared_pot_degraded` / `_shared_pot_store_errors_total` for
shared-pot health. Counts are at **Bundle** granularity so the ~600k/s per-signature
verify hot path stays uninstrumented; per-reason **drop** counts live in the run
summary (`Report()`) + the stderr progress, not the live scrape. The listener is
bound at startup, so a bad `--metrics-addr` / taken port fails loud rather than
silently dropping openintel's series.

## Deployment (local-box project)

openintel ships as a committed compose project at
[`deploy/extractors/openintel/`](../../deploy/extractors/openintel/), run like the
streaming extractors (bitcoin/cardano/ethereum/gnosis) on the controller host next to
the czds mirror, submitting to the local bn-api directly on the controller's docker
network — except it is a **BATCH one-shot**: it walks the mirror, verifies+submits, and
exits. A clean finish (exit 0) stays exited; on a crash it runs `restart: on-failure:5`,
so a mid-run failure (e.g. a controller redeploy recreating bn-api) restarts and resumes
from the `/state` done-markers rather than dying permanently.

    cp deploy/extractors/openintel/.env.sample deploy/extractors/openintel/.env   # then edit
    docker compose -p openintel-extractor -f deploy/extractors/openintel/docker-compose.yml up -d --build
    docker compose -p openintel-extractor -f deploy/extractors/openintel/docker-compose.yml logs -f openintel-extractor

The mirror is bound read-only; the metrics port and all publishes are loopback-only
(`127.0.0.1`). Resume done-markers persist on the `${OPENINTEL_STATE_DIR}` bind
(mounted at `/state`), so a re-launch skips finished part files. Joining the Redis shared
pot is the opt-in in `docker-compose.override.yml.sample`; a `--max-bundles-per-sec` floor
needs a `command:` override that repeats the base flags.
Bring-up and operation follow `deploy/extractors/README.md`.
