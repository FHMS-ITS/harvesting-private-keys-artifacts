# Backfill — replaying legacy msgpack data

The `bn backfill` subcommand replays one pre-rewrite msgpack file
through the running `bn api`'s `SubmitStream`. Historical data goes
through the **same** validator + dedup-`r` + inline-recovery path as
live data, rather than writing Postgres directly.

`bn backfill` submits exactly like a live extractor: it persists, dedups, and runs
inline dup-nonce / k==d / small-nonce / reuse recovery, and **enqueues its dirty
scheduling axes** into `bn.pending_schedule` for the `bn schedule-dispatch` worker,
which applies the per-source targeting gate (default-off). With the source's bias classes disabled the dispatcher publishes
nothing for it. Because targeting is
forward-only, a population ingested **before** its classes were enabled still needs
an explicit retroactive catch-up: `bn schedule` (see the
[CLI reference](cli.md#bn-schedule)) walks the ingested keys oldest-first
and direct-publishes the currently-feasible cells, windowed per each target's
`window_mode`, resumably and idempotently.

## Invocation

```bash
bn backfill --from /data/2025-09-bitcoin.msgpack \
            --source bitcoin \
            --curve SECP256K1 \
            --algo ECDSA \
            --api-addr bn-api:50051 \
            [--skip 0] [--rate 0] [--publish-streams 1] \
            [--max-queue-depth 0] [--resume-queue-depth 0] \
            [--queue-poll-interval 2s] [--amqp-url ...]
```

`--from` and `--source` are required at the boundary. `--curve` and `--algo`
come from the explicit flag **or** a recognized token in `--from`'s base name
(case-insensitive); see *Curve / algo resolution* below. `--api-addr` resolves
from `BN_API_ADDR` when the flag is omitted (the `bn-migrate` container sets it
to `bn-api:50051`), so an in-cluster backfill needs no `--api-addr` flag; it
still fails loud anywhere both are unset. `--skip N` resumes a previously
interrupted run by advancing past the first `N` records. `--rate R` caps
submissions at `R` bundles/second (`0` = unlimited; see *Operational
properties*). `--max-queue-depth` turns on adaptive backpressure on the
`sig.ingest` queue (also *Operational properties*). `--publish-streams N` fans
the replay across `N` concurrent `SubmitStream` RPCs to pipeline broker confirms
(`1` = single stream; also *Operational properties*).

For multiple files, the operator wraps with a shell loop. Inside the
`bn-migrate` container (`BN_API_ADDR` preset) with curve/algo-tokened
filenames, this is just:

```bash
for f in /data/extractor/*_secp256k1_ecdsa.msgpack; do
    bn backfill --from "$f" --source bitcoin   # curve, algo, api-addr all resolved
done
```

## Curve / algo resolution

`--curve`/`--algo` are resolved strictly and fail-loud from two sources — never a
fuzzy guess (a wrong curve would silently ingest under the wrong field and corrupt
the corpus):

- **Explicit flag** (authoritative). Case-insensitive over the canonical
  [curve](constants.md#curve) and [algo](constants.md#algo) names.
- **Filename token.** The base name is split into separator-delimited fields and
  each field is matched **as a whole** (case-insensitive) against a recognized
  token: the canonical curve names plus the aliases `nist256p`/`prime256v1`,
  `nist384p`, `nist521p`, `ed25519`, `ed448`, and the algo tokens `ecdsa`,
  `schnorr`, `eddsa`. Whole-field matching (not substring) means a token buried in
  a longer run does **not** match — `host_nist256ping` and `backup_secp256k19`
  infer nothing and fail loud rather than silently picking the wrong curve.

The resolution rules (`curve` shown; `algo` is identical):

| flag | filename token(s) | result |
|------|-------------------|--------|
| set  | none, or all == flag | use the flag |
| set  | **any token ≠ flag** (incl. the 2nd of an ambiguous name) | **error** — fix the flag or the filename |
| unset| exactly one curve  | use the filename token |
| unset| two+ distinct curves | **error** — pass `--curve`/`--algo` to disambiguate |
| unset| none               | **error** — required, not given and not inferable |

A legacy file whose name carries no algo token (the producer left ECDSA
implicit, e.g. `SECP256k1.json`) is the "unset + none" row: pass `--algo`
explicitly rather than the loader guessing ECDSA-by-absence.

## Msgpack record schema

The legacy producer writes one record per pubkey. Each record is a map with
two required fields:

```yaml
Q:   bytes   # SEC1-compressed pubkey
sig:
  - h: bytes    # message hash (big-endian)
    r: bytes    # ECDSA/Schnorr r component (big-endian)
    s: bytes    # ECDSA/Schnorr s component (big-endian)
  - {...}
  - ...
```

The record-level `algo`/info-tail keys are ignored — the caller's `--algo` flag
is authoritative. But every key **beyond** `h`/`r`/`s` inside a `sig` map *is*
captured (stringified by type — bytes as hex, numbers as decimal) into that
signature's `Signature.metadata` and forwarded, so backfilled signatures keep
their per-signature provenance (Bitcoin `blk`/`tx`/…) rather than dropping it.
That metadata rides through the gRPC submission and counts against the
per-request chunk cap (see *Operational properties* → concurrent publish
streams). Records with empty `Q`, no `sig` entries, or an empty `h`/`r`/`s`
field surface as conversion-level rejects.

## Operational properties

- **Optional rate cap (`--rate`).** By default (`--rate 0`) backfill
  submits as fast as the validator + the single Postgres ingest
  transaction (dup-`r` probe + conflict-aware insert + delta count +
  `bn.pending_schedule` enqueue) + ack cost per bundle allow. When a backfill must run
  *alongside* an active attack fleet rather than in a paused-ingest
  window, that full-tilt write storm shares one Postgres WAL with the
  result-handler and can starve it (`attack.result` grows unbounded).
  `--rate R` paces submissions at `R` bundles/second as an operator
  relief valve. Pacing is per **bundle** (`SubmitRequest`), the unit
  that bounds API write pressure; one heavily-reused pubkey may be split
  into several bundles. Pacing changes only throughput, never
  correctness — structural idempotence (below) is unaffected. The
  durable, self-tuning fix is the batched result-handler;
  `--rate`
  is the manual lever in the meantime.
- **Adaptive backpressure (`--max-queue-depth`).** `--rate` is a *static*
  ceiling — you have to guess a bundles/second the ingest worker can sustain.
  `--max-queue-depth D` instead self-tunes to the worker: the replay submits at
  full tilt until the `sig.ingest` **ready** backlog (messages the API has
  published but the worker hasn't drained — `rabbitmq_queue_messages_ready`)
  reaches `D`, then **pauses** until it drains back to `--resume-queue-depth`
  (default `D/2`), then resumes — a high/low-water hysteresis loop. Because the
  API publishes one message per submitted bundle *synchronously*, pausing the
  submit loop directly stops `sig.ingest` from growing, so the backlog can never
  run away into the millions regardless of how slow the worker is. It needs
  `--amqp-url` (or `BN_AMQP_URL`) to read the live depth, probes it at most once
  per `--queue-poll-interval` (default `2s`), and **composes with `--rate`** —
  set both to cap the per-second rate *and* bound the standing backlog. `0`
  (the default) disables it. A broker probe failure aborts the run loud rather
  than silently dropping the throttle; like `--rate`, it changes only
  throughput, never correctness (structural idempotence is unaffected).
- **Concurrent publish streams (`--publish-streams`).** The publish path is
  bound by broker-confirm latency: a single `SubmitStream` waits for one
  bundle's confirm before sending the next, so a fast ingest worker idles
  between confirms. `--publish-streams N` (default `1`) fans the replay across
  `N` concurrent `SubmitStream` RPCs drawing from one shared record queue,
  pipelining their confirms for a near-linear speedup until the ingest worker
  becomes the limit (4–16 is the useful range). It changes only throughput,
  never correctness: every record is submitted exactly once across the streams
  (the shared summary counters are mutex-guarded), and `--rate` /
  `--max-queue-depth` still bound the **global** submission across all streams,
  not per-stream.
- **WAL-durability relief for a WAL-bound drain (`synchronous_commit`).** A
  full-tilt bulk backfill is a write storm: on a WAL-bound controller the ingest
  transactions serialise on the WAL flush (`LWLock:WALWrite` / `IO:WalSync`
  dominate `pg_stat_activity`) and the drain crawls no matter the
  `--publish-streams` or `BN_INGEST_CONCURRENCY` — the WAL fsync is the floor.
  Because a msgpack backfill is **idempotent and file-replayable** (the file is the
  durable source of truth; `--skip` resumes and the `bn.signatures` PK dedups a
  re-run), its durability can be traded for throughput: set `synchronous_commit =
  off` on Postgres for the duration of the drain, then revert. A crash then loses
  at most the last ~0.6 s of commits — which a re-run simply re-applies — while the
  database stays **consistent** (this is *not* `fsync=off`; no corruption, only
  recent-commit loss).

  ```sh
  # enable for the drain (reloadable, no restart)
  docker compose exec -T postgres sh -c 'psql -U "$POSTGRES_USER" \
    -d "$POSTGRES_DATABASE" -c "ALTER SYSTEM SET synchronous_commit = off"'
  docker compose exec -T postgres sh -c 'psql -U "$POSTGRES_USER" \
    -d "$POSTGRES_DATABASE" -c "SELECT pg_reload_conf()"'
  #   ... run the backfill and wait for the queue to drain ...
  # revert to the durable default when done
  docker compose exec -T postgres sh -c 'psql -U "$POSTGRES_USER" \
    -d "$POSTGRES_DATABASE" -c "ALTER SYSTEM RESET synchronous_commit"'
  docker compose exec -T postgres sh -c 'psql -U "$POSTGRES_USER" \
    -d "$POSTGRES_DATABASE" -c "SELECT pg_reload_conf()"'
  ```

  **Server-global — pause live ingest first.** `synchronous_commit` is set on the
  whole server, not per submission (there is no live/bulk discriminator left on the
  ingest path to gate a per-transaction `SET LOCAL` on), so it *also* relaxes
  durability for any **live** extractor ingesting concurrently. A live signature is
  queue-only: a crash that drops its async commit loses it irrecoverably (the
  extractor's cursor has already advanced), unlike a backfill's file. So only run an
  async-commit drain with live extractors stopped. Durability-preserving WAL tuning
  (larger `wal_buffers`, `commit_delay` / `commit_siblings` group commit) was tried
  and proved insufficient at multi-hundred-GB scale, which is why this
  operator-driven global toggle is the accepted lever.
- **Per-request chunk cap bounds both wire bytes and signature count.** One
  pubkey's signatures normally
  ride in a single `SubmitRequest`, but a massively-reused address can exceed
  the API's gRPC receive limit. `splitBundleBySize` splits such a bundle across
  requests, sizing each chunk by its **serialised** wire size (`proto.Size` —
  `h`/`r`/`s` *and* per-signature metadata, which for Bitcoin provenance can
  dwarf the signature itself) so no chunk overruns the limit, **and** capping
  each chunk at `maxBundleSigCount` (10 000) signatures so a mega-key can no
  longer overrun one `ApplyIngest` transaction's
  `idle_in_transaction_session_timeout` — a byte-only split of an ~11M-signature
  address is ~414k sigs per chunk, enough to hit that timeout mid-write and
  requeue forever. Splitting is
  state-equivalent: the `bn.signatures` PK dedups and the transactional delta
  count is unchanged whether a pubkey arrives in one request or several.
- **Validator rejects skipped-and-counted, not fatal.** A multi-day
  backfill over billions of records can't abort on one malformed
  legacy row. The final summary surfaces the count + a bounded sample
  of verbatim reject messages + reject reasons bucketed on the first
  60 chars.
- **Msgpack decode errors are fatal.** Those indicate file-level
  corruption rather than one bad record; continuing would silently
  drop everything past the corruption point.
- **Idempotent structurally.** The `bn.signatures` `PRIMARY KEY (key_id,
  r, msg_hash)` collapses duplicates and the transactional delta count
  of `signature_count`
  produces the same value on re-run (a re-run inserts zero new rows, so
  the delta is 0). `submission_id` is set deterministically
  to `hash(file_path + record_offset)` for log correlation only — it
  is **not** used for dedup.

## Output summary

While the replay runs, a `backfill progress` line is logged to **stderr**
each time the integer percent of the file consumed advances — so a
multi-day run shows movement instead of going silent, bounded to ~100
lines for the whole replay regardless of file size or throughput:

```
time=... level=INFO msg="backfill progress" percent=37 bytes=1928374650 total=5212349900 processed=842311
```

Percent is by **file size**, not record count (the record count is unknown
until EOF). The byte gauge leads the record currently being processed by at
most one decoder buffer (~16 MiB, the read buffer the replay wraps the file in
for throughput), immaterial against the multi-GB files this paces. A `--skip`
resume still emits progress while it fast-forwards past already-ingested records.

The summary written to stdout at run end:

```
backfill summary: submitted=12345 accepted=12340 rejected=5
rejects by reason class (first 60 chars):
  [3x] record 4117: sig[2] has empty h/r/s field
  [2x] api: source "btc-test" not in bn.sources
sample reject messages:
  - record 4117: sig[2] has empty h/r/s field
  - record 8201: sig[0] has empty h/r/s field
  - ...
```

A non-zero reject count is **not** a backfill failure — it means some
legacy rows would have been rejected by the live pipeline too, which is
the desired equivalence. Investigate only if the count or
pattern is unexpected.

## Test surface

Unit tests (no testcontainers):

- `msgpack_test.go`: `recordToBundle` golden cases for ECDSA + Schnorr;
  rejects (empty `Q`, empty `sig`, empty `h`/`r`/`s`); `recordToBundle` forwards
  per-signature provenance into `Signature.metadata`; `splitBundleBySize`
  chunking — under-cap stays one chunk, a split preserves order + metadata, an
  oversized lone signature is isolated, and `TestSplitBundleBySizeBoundsMetadataBytes`
  pins that each chunk is bounded by its **serialised** size (`proto.Size`,
  metadata included) not just `h`+`r`+`s`; `MsgpackSubmissionID` determinism +
  uniqueness across offset / file; `validateMsgpackArgs` rejects every
  required-field gap (including `Streams < 1`).
- `progress_test.go`: the per-percent progress cadence (one line per
  whole-percent advance), zero-total silence, and the byte-counting reader.
- `internal/backpressure/gate_test.go`: the `QueueGate` hysteresis — disabled (nil)
  no-op, below-high proceed, sub-poll probe throttling, flood-then-drain
  pause/resume, inclusive high-water mark, context-cancel-during-pause unwind,
  inspect-error propagation, and `NewQueueGate` threshold/interval validation.
  `QueueGate` lives in the neutral `internal/backpressure` package — it once also
  backed the live ingest-worker's outbox-depth gate, removed in Stage 2,
  so this backfill is now its sole user.
- `cmd/bn/cmd_test.go`: the four backpressure flags register with their
  documented defaults (`max-queue-depth` 0, `resume-queue-depth` 0,
  `queue-poll-interval` 2s, `amqp-url` ""), and `--max-queue-depth > 0` with no
  `--amqp-url`/`BN_AMQP_URL` fails loud at the amqp-url gate (no guessed URL).
  `TestBackfillPublishStreamsFlag` pins `--publish-streams` defaulting to `1`
  and the CLI-boundary rejection of `< 1`. Also the curve/algo resolution: `parseCurve`/`parseAlgo` case-insensitivity,
  `curvesInBase`/`algosInBase` (whole-field token + alias match, no buried-token
  false match, not-found, two-distinct), the `resolveCurve`/`resolveAlgo` policy
  table (flag wins, any conflicting token errors, alias agreement, filename
  supplies an absent flag, ambiguous/none error), end-to-end filename inference
  through `backfillCmd`, and `--api-addr` BN_API_ADDR fallback +
  fail-loud-when-unset (both mutation-checked against gate removal).

End-to-end testcontainers integration tests (`msgpack_integration_test.go`,
msgpack file → backfill → assert Postgres state matches what live ingest
would produce): `TestBackfillIntegration_ValidBundleFlowsEndToEnd`,
`TestBackfillIntegration_RejectCountedAndStateLands`,
`TestBackfillIntegration_SecondRunIdempotent` (re-run idempotence), and
`TestBackfillIntegration_QueueGateGatesSubmitLoop` (a flooding gate forces the
submit loop through the pause/re-probe path before the corpus lands), and
`TestBackfillIntegration_MultiStreamLandsSameState` (a `--publish-streams 4`
replay lands the identical Postgres end-state — keys and signature counts, and the
same enqueued `bn.pending_schedule` axes that the dispatcher turns into
`attack.scheduled` jobs for the crossing key only, and only once, gated by
targeting — as a single stream, guarding the fan-out against dropped or
double-counted bundles). The broker-side depth read it relies on is covered by
`TestQueueDepthReadyCount` in `internal/amqp`.

## Cross-references

- [CLI reference](cli.md#bn-backfill).
- [Operator runbook — backfill procedure](runbook.md#backfill-from-legacy-msgpack).
