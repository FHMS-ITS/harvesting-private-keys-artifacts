# Schemas

Protobuf is the source of truth for every type that crosses a process
boundary — gRPC requests, queue payloads, and the typed view of a key
record. Source lives under `schemas/biased_nonces/v1/`; `buf` generates Go
and Rust bindings.

## Package layout

| File | Contents |
|---|---|
| `types.proto` | Shared primitives: `Curve`, `Algo`, `KeyState`, `Outcome`, `BiasType` enums; the `Signature` message. |
| `ingest.proto` | The ingest surface: `Bundle`, `SubmitRequest`/`SubmitResponse`, the `IngestService` gRPC service. |
| `attack.proto` | Internal queue payloads: `AttackParam`, `AttackJob`, `EmbeddedSig`, `AttemptResult`, `SignatureRef`, `AttackJobResult`, and the `AttackJobBatch` / `AttackJobResultBatch` envelopes that carry K of them per message. Never seen by extractors. |
| `keys.proto` | `KeyRecord` — a typed view of one `bn.keys` row for ops/tooling. |
| `verify.proto` | Pipeline-verification corpus: `VerifyCase`, `ExpectedOutcome`, `Origin`, `SubmissionPath`. Consumed by `bn verify-pipeline`. |

The integer values of the five enums are the wire/DB contract; they have a
generated canonical home in [Constants](constants.md). All messages live in
package `biased_nonces.v1`. Enums carry an explicit `*_UNSPECIFIED = 0` zero
value (proto3 convention); proto3 has no `required` keyword, so required-ness is
enforced by validation at each boundary.

## Core messages

### `Signature`

One signed message: the `(msg_hash, r, s)` triple plus optional per-signature
provenance (`metadata`). Fixed-width per the enclosing `Bundle.curve`;
`msg_hash`/`s` are big-endian for every algo, but `r`'s byte order is per-algo:
ECDSA/Schnorr's `r` (a field x-coordinate) is big-endian; EdDSA's `r` (the
compressed point encoding `R_enc`) is **not** — it travels in its native
little-endian RFC 8032 form, since it's a point encoding rather than a field
element (verified against `rust/crates/worker/src/run.rs::decode_point_bytes`;
see [extractors/solana.md](../extractors/solana.md#byte-order)). The fields'
meaning is per-algo (the consumer keys off `Bundle.algo`): ECDSA `msg_hash` is
`bits2int(H(m))` ([Mathematical facts](../math.md)); for EdDSA, `msg_hash` is
the precomputed challenge `e = H(R_enc‖A_enc‖M) mod L`, since the fleet is
fetchless and `M` is unbounded. A single signed message is a **signature**,
never a "sample" ([Glossary](../glossary.md)).

### `Bundle`

The set of `Signature`s for one target pubkey, carrying the `curve`, `algo`,
and registered `source` they share, plus key-level `pubkey_metadata`. The
unit of work flowing into the pipeline. Extractors submit `Bundle`s; the
ingest worker fetches them off `sig.ingest`.

### `AttackParam`

One resolved attack-params instance to run on a job's single fetch. The
scheduler computes these from the formula config (or reads a tuned frontier row)
and carries them **inline** on the `AttackJob` — the worker runs from them
directly and never reads `bn.attack_params`.
The `(bias_type, bias_position, bias_size, signature_count, normalized)` tuple is
the natural key the result handler writes to the ClickHouse `bn.attempts_ledger`. Each carries its
`reduction` (`flatter` | `lll` | `bkz`), `reduction_params`, `eliminate_alpha`,
and the scheduler-stamped orientation flags `centering` and
`reconcile_orientation` —
the worker obeys these.

Each param also carries its **window plan** — `window_offsets` and the parallel
`window_ingest_offsets` (`repeated uint32`), REQUIRED non-empty.
Each offset `k` in
`window_offsets` selects the array window `[k, k + signature_count)` of the job's
embedded snapshot this param attacks; `window_ingest_offsets` is the parallel
**ingest-order** offset (`ord−n`, the oldest-anchored ordinal in the key's whole
history — not a raw `ingest_seq`) of each window, carried for replay/provenance
reporting (`winning_offset` is echoed in this space, not the array index). Oldest-N is the
explicit single-window `[0]` plan; an **empty** list is invalid and rejected at the
worker (`validate_job` `no_windows`) — the stale-omitted-cell tripwire, so a
mis-omitted windowed cell fails loud rather than silently running as oldest-N over a
mid-key band.

### `AttackJob`

The unit of work the worker runs; jobs travel K-per-message in an `AttackJobBatch` on
`attack.scheduled` (results likewise in `AttackJobResultBatch`). One job bundles **every attempt emitted
across the signature-count thresholds a single ingest crosses for one (pubkey,
scope-axis)** — so the worker runs the cheapest lattice first and stops at the
first success:

- `job_id` — the 16 raw bytes of the UUID identifying the bundle of attempts
  (`bytes(16)`; decodes
  to the same `uuid.UUID` the ledger keyed on).
- `pubkey`, `curve`, `algo` — carried inline so the worker dispatches the
  curve/algo arm without a DB round-trip.
- `params` — `repeated AttackParam`, the resolved attack-params rows to run on
  the single fetch (1..N, typically 1–4, one per bias class tuned at this
  count); each carries its own scheduler-resolved orientation flags.
- `source` — the attack scope:
  a registered `bn.sources` name, or the `@pooled` sentinel for the cross-source
  axis.
- `signatures` — `repeated EmbeddedSig`, the N-oldest signature snapshot for the
  job's `(pubkey, scope)`, oldest-first by `ingest_seq`,
  embedded at publish by
  the `bn schedule-dispatch` worker on the live path (or by `bn schedule` /
  `bn experiment` on the direct-publish paths).
  N is the max `signature_count` across `params`; each bundled param attacks the
  window its `window_offsets` selects into this snapshot (oldest-N = the `[0]`
  prefix).

Fields 6 (`scheduled_at_ms`), 8 (`s_normalization`) and 10 (`sweep`) are **reserved**:
`scheduled_at_ms` was a write-only wall-clock stamp no production consumer read,
dropped with the wire cut;
orientation rides the per-param `centering` / `reconcile_orientation` flags, not the
job.

### `AttemptResult` / `AttackJobResult`

The worker reads the embedded signature snapshot once, runs each bundled
attempt, and publishes one `AttackJobResult` (matching the job 1:1) carrying a
`repeated AttemptResult`. Each `AttemptResult` echoes the attack-params natural
key it ran (`bias_type`, `bias_position`, `bias_size`, `signature_count`,
`normalized` — no `attack_params_id`, since params are no longer table-backed)
and records the attempt's `outcome`, `wall_time_us`, its own `completed_at_ms`,
and a discriminated payload (`recovered_private_key` on success, `error_message`
on error). Each attempt also carries `windows_tried` — the number of window
reductions it actually ran (`outcome != ERROR ⇒ windows_tried >= 1`, one-directional;
a pre-loop synthesized ERROR reports `0`), credited per attempt as the CH-ledger
`reductions` — and, on SUCCESS only, `winning_offset` — the **ingest-order** offset
(`ord−n`, oldest-anchored ordinal — not a raw `ingest_seq`) of the window that
recovered the key (`0` = oldest-N won; no `-1` sentinel), read into
the `key_break_class` replay provenance.
`AttackJobResult` echoes
`pubkey`, `curve`, `algo`, and `source` so the result handler writes
`bn.attempts_ledger` rows without a lookup.

On a SUCCESS, the `AttackJobResult` also carries `recovery_signatures` — a
`repeated SignatureRef { bytes r; bytes msg_hash; }` naming the reduced signature
set the job recovered from, by `(r, msg_hash)` content identity (field-width
big-endian, as `bn.signatures` stores them). It is the winning attempt's first
`signature_count` signatures; the snapshot is per-job, so the set lives at
job-result level, not per `AttemptResult`. Populated **only** when the job
produced ≥1 SUCCESS — failure/error-only jobs leave it empty. The result handler
persists it into the HNP `bn.key_break_class` row's `replay` provenance blob (the
winning `(r, msg_hash)` set + per-nonce orientation + bias/reduction params) as the
citable, reproducible "these signatures broke this key" record — the `bn.recoveries`
sidecar it superseded held only the bare signature set.

## Codegen

```bash
pixi run schemas          # buf generate -> Go + Rust bindings
pixi run schemas-lint     # buf lint
pixi run schemas-check    # lint + freshness (regen produces no diff)
```

Bindings are committed:

- **Go** — `schemas/gen/go/biased_nonces/v1/*.pb.go`, imported as
  `bn/schemas/gen/go/biased_nonces/v1`.
- **Rust** — the `biased-nonces-schemas` crate at `schemas/gen/rust/`,
  consumed by the `rust/` workspace via a path dependency. The crate
  root is the buf-generated `src/mod.rs`.

Codegen uses buf remote plugins (`protocolbuffers/go`, `grpc/go`,
`community/neoeinstein-prost` + `prost-crate`) — no local `protoc-gen-*`
installs.

## Cross-language wire compatibility

`schemas/contract/` (Go) and `rust/crates/worker/tests/contract.rs`
(Rust) pin wire compatibility: each language decodes a golden message
produced by the other (committed under `schemas/testdata/`) and asserts the
field values. The tests fail loudly if a golden is missing.
