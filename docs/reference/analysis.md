# Read-side analysis

The read side turns recovered keys into the project's empirical results: the
recomputed signing nonce of every signature and each key's bias characterisation. It is
produced **on demand** by the single [`analyze`](#the-analyze-command) command — a batch
pass, not a live writeback — which reads the recovered keys read-only from Postgres,
recomputes their nonces, classifies the bias, and writes everything into a **SQLite**
file that the loopback-only [Flask dashboard](dashboard.md) serves read-only.
There is no live pipeline into Postgres analysis tables and no offline export step.

The structural correlation-lead hunt no longer runs as part of this command (it was the
dominant compute cost and is unrelated to bias classification) — it is the standalone
`correlate` command (`python -m analysis.correlate`, pixi `correlate`), which writes its own
`correlations.sqlite`. The `analyze` build carries no `correlation_lead` table at all; the
dashboard `ATTACH`es `correlations.sqlite` (via `dashboard --correlations`) and joins its leads
to the signatures on the content key `(pubkey, source, r, msg_hash)`.

## The `analyze` command

`analyze` (`python -m analysis.analyze`, `pixi run analyze`) reads Postgres
**read-only** (a wrong DSN fails loud at connect) and is the only Postgres reader behind
`dashboard.sqlite`. One invocation:

1. Reads every recovered `(pubkey, source)` scope and its signatures from Postgres.
2. **Recomputes each signature's nonce** `k` itself in Python
   (`analysis.classification.nonce.recompute_nonce`), via the simple per-algo
   modular inverse — the [math contract](#the-math-contract) below.
3. **Classifies the bias** per break-class with the exact decoupled classifier
   (`analysis.classification.classify`).
4. Writes base facts + findings into the `--sqlite` file (default
   `analysis/dashboard.sqlite`). It writes no correlation surface — the hunt is the separate
   `correlate` command (see the note above).

It is **incremental** — a re-run recomputes only scopes whose `signature_count` differs
from the SQLite `key_scope.analyzed_at_signature_count` watermark — and **parallel**
(`--jobs N` fans the per-scope work across worker processes; the main process is the
single SQLite writer). `--pg-url` resolves **flag > `BN_PG_URL` > the compose stack's
default DSN**; the classifier's leftover-orientation significance floor is env-only
(`BN_ANALYSIS_CORRELATION_FLOOR_BITS`, default 32). The SQLite schema (tables
`build_meta` / `key_scope` / `finding` / `signature` / `signature_finding`) is documented on the
[dashboard page](dashboard.md#the-analyze-sqlite-source); its authority is
`analysis/analyze/store.py`. Correlation leads live in a SEPARATE `correlations.sqlite`
(the `correlate` command), not this file.

**On-chain placement + temporal figures.** The build also parses each signature's on-chain
placement from `bn.signatures.metadata` — `signature.block_time` (unix seconds) /
`block_height` (block number, or a slot for cardano/solana), and the per-key `key_scope.first_seen_*`
(earliest **own-source** signature — the min is restricted to `source == scope.source`, since
block height/time are chain-native and a scope reads its pubkey's cross-source `key_id` union).
The parse is per-source (`analysis/analyze/temporal.py`): a two-grammar
field, so a generic `->>'t'` is unsafe (bitcoin `t` is a block time, solana `t` is a *txid*);
a source with no spec yields `(None, None)` and logs a loud once-per-source warning at runtime
(except the `@pooled` sentinel) rather than silently losing its temporal placement. The standalone `figures`
command (`python -m analysis.figures`, pixi `figures`) renders the paper's temporal figure from
this — **recovered keys over block/slot height, by bias class, one panel per source** (matplotlib,
PNG+PDF to `--out`, default `paper/figures/`). We only observe *broken* keys, so it is the temporal
distribution of the broken population, never a hit-rate.

**The live D1/D2/D3 writeback services are deleted.** Historically the read side ran
as three event-driven writeback services — a Rust nonce-recompute worker (D1), a Python
bias worker (D2), and a Python correlation worker (D3) — chained off an
`analysis`/`analysis_done` `NOTIFY` doorbell and materialising into `bn.analysis_*`
Postgres tables read by a `bn dashboard` Go service. That whole path is retired
(migration 0039 drops the `bn.analysis_*` tables and the `bn.pending_analysis`
queue). `analyze` now does D1+D2 in one on-demand pass (D3 is the standalone `correlate`
command) and the nonce "cache" is the SQLite file itself.

The pure, citable correlation algorithms (`analysis.correlations.*`) are UNCHANGED and
still importable — `analysis/correlate/build.py`'s `_signature_leads`/`_tag_scope_winner`
wrap them, driven by the standalone `correlate` command, not the `analyze` build (see the
"Structural correlations" section below). `analyze` runs in the lean, DuckDB/pyarrow-free
`analysis-writeback` pixi env.

Vocabulary
(cutoff, source, orientation, the bias classes) lives in
[the glossary](../glossary.md); the math facts the recompute relies on live in
[MATH.md](../math.md); the PG enum codes live in [constants.md](constants.md). See
also the [architecture overview](../architecture/overview.md).

## The math contract

`analyze` recomputes the *same* nonce the worker reduced, not a generic
re-derivation, so three seams are pinned against the worker's behaviour. These are the
rules; the canonical statements (the `bits2int` / hash-width rule, the curve→hash
pairing) live in [MATH.md](../math.md) and are not restated here.

1. **ECDSA.** `k = s⁻¹·(h + r·d) mod n` takes the stored `msg_hash` as a raw `h`
   with exactly **one `% n` reduction and no leftmost-bits truncation** —
   identical to `hnp::build_ecdsa_hnp` (`s_inv · (h % n)`). The stored
   `bn.signatures.msg_hash` already holds `h = bits2int(H(m))`, width-normalised
   by the extractor (RFC 6979 §2.3.2; see [the glossary](../glossary.md)) — **not**
   reduced to `e = h mod n` — so `recompute_nonce` applies only the single `% n`
   and never re-truncates. Curves where `bitlen(hash) > bitlen(n)` therefore
   follow the convention that produced the worker's nonce.
2. **Schnorr/BIP340.** `k = (s − e·d) mod n` with `e = bip340_challenge(r, p_x, h)`,
   `p_x` the stored x-only pubkey and `r` the full field x-coordinate. The stored
   recovered key is used as the even-Y canonical scalar as-is: the HNP solver stores
   it already canonicalised (`hnp::canonicalize_even_y`), and the recompute does not
   re-derive `d·G` to check. The reference signer does not force `R` to even-Y, so a
   recovered nonce's `R` may be either parity — the strongest reconstruction the
   stored `r` permits is `(k·G).x == r`.
3. **EdDSA** (Edwards curves 8–9). `k = (s − e·a) mod L` (the same relation as the
   worker's `curve_ops::eddsa::recover_nonce_eddsa`), with `e` the stored challenge.
   EdDSA scalar BLOBs are big-endian fixed-width at the curve's `encoding_len`
   (Ed25519 = 32, Ed448 = 57) — the pipeline's store convention (the worker's
   `be_fixed`), not EdDSA's native little-endian. `r` carries the raw encoded point
   `R_enc`, opaque, never read as an integer.

The recompute itself validates nothing beyond what Python's `pow(s, -1, n)` enforces
(`s ≡ 0 (mod n)` raises): it does not reject `k == 0`, an out-of-range recovered key or
`r`, or an off-width blob. The width contract is enforced where the `analysis.nspace`
helpers read the BLOBs (below).

## Scalar-BLOB + n-space conventions

Every scalar column the algorithms read (`k`, `r`, `s`, `msg_hash`, the recovered
`d`) is a big-endian BLOB fixed to the row's curve reference width (`field_bytes`
for Weierstrass, `encoding_len` for EdDSA) and left-zero-padded — the BLOB-width
contract. The pure helpers in `analysis.nspace` (`blob_to_int`, `top_bits_nspace`,
`bottom_bits`, `nonce_bits_nspace`, `igo_constant`) are the load-bearing
arithmetic the classifier and matcher fold over; a width mismatch fails loud.

A nonce's bias is defined in **n-space**: the leading/trailing bits of the value's
`bitlen(n) = n.bit_length()`-bit window, matching the worker's `nbits = n.bits()`.
The classifier renders nonces in n-space (`nonce_bits_nspace` / `top_bits_nspace`)
and the matcher in the bytes sibling (`nonce_value_nspace`), not the `field_bytes·8`
padded blob. For secp256k1 the two
coincide (256); for secp521r1 they differ (521 vs 528), where a blob-width reading
would offset a true L-bit prefix by the 7 pad bits. Suffix extraction
(`bottom_bits`) is unchanged — the byte-width pad is MSB-side, a no-op for low
bits.

The curve maps (`curve → field_bytes`, `curve → n`) and the frozen bias-class
vocabulary live in the pyarrow-free `analysis.bundle.curves`, a manual mirror of
`internal/curve/curve.go` + `internal/eddsa/eddsa.go`. A Python anti-drift test
(`test_schema_maps`) pins the curve orders against those Go sources, and the Rust `curve-ops`
test `bundle_names_match_the_python_consumer_schema` reads `curves.py` as text to
pin `Curve::bundle_name()` against its `CURVE_FIELD_BYTES` keys — so a rename on
either side fails loud.

## Bias classification (exact, decoupled)

Bias classification is an **exact, empirical** characterisation run **on-demand** by
`analyze`, decoupled from what the attack recorded:
`analysis.classification.classify` (pure — no DB, no producer) discovers the bias from
the recomputed nonces (`analysis.classification.nonce`), finds the maximal shared-bit
run, canonicalises by content (zero/common) and position (prefix / suffix / interior
offset), chooses the biased subset and run length by a two-stage corroboration objective
— under the winning-sample gate (a replay blob is present — the common case) the **deepest**
run every winning-sample signature shares (the proven-biased core is never dropped, and depth,
not a coincidental-count product, is what stops a shallow background coincidence from burying a
genuine deep bias in a small window); with no blob, an `L·(m−1)` knee-finder discovery fallback
— then a coverage-broadening step that widens a deep,
narrow core to a shallower / relocated run more signatures share (a varying-`m` IGO key's
per-`m` common-suffix → the interior `zero-offset` band all its sigs share), zero-canonicalises
an interior common run that is the ±k image of a zero band on a folding source (undoing the
group-boundary inflation that would report that IGO band as `common-offset`), resolves
per-nonce orientation (the recovery **replay blob** is the anchor; leftovers by
correlation, ambiguous below the 32-bit floor), and flags review only on a **genuine**
inconsistency — never a mere refinement of the recorded seed. A recovered set sharing no bias
above the 4-bit lattice-feasibility floor abstains to `unknown` + `needs_review` rather than
emitting a sub-floor class; a winning window whose signatures share no above-floor bias falls
back to discovery over all signatures and is flagged `needs_review`. Because a recovered key
accumulates a multi-cause profile,
`analyze` emits one `finding` per break-class and the classifier reports the true
empirical bias, not the attack's first-working cell.

The class vocabulary is `analysis.bundle.curves.BIAS_CLASSES` — the four end classes,
the two interior `*-offset` classes, the structural recovery causes
`duplicate-nonce` / `k-equal-d` / `k-equal-qx` / `k-equal-qy` / `shared-nonce` /
`small-nonce` / `nonce-is-hash` / `small-private-key`, and the `unknown` abstention. The
model is defined in [CONTEXT.md](../../CONTEXT.md) (Classification / Shared pattern /
Review queue). The recovery **provenance** the classifier anchors on — the winning
window's `(r, msg_hash)` set + per-nonce orientation + bias/reduction params — lives in
`bn.key_break_class.replay` (see [Database](database.md)), not a live
analysis table.

## Structural correlations

`analysis/correlations/` hunts structural matches between each recovered key's
signing nonces and a wide menu of targets, over both orientations, with only a
min-match-length noise floor (no significance gate). These are deliberately
*leads*.

**Run by the standalone `correlate` command, not the default `analyze` build.** The
algorithms below are unchanged and fully covered by their own unit tests
(`analysis/writeback/tests`, `analysis/correlate/tests/test_tag_winner.py`), but `analyze`
no longer drives this search per scope — it was the dominant compute cost and produces
leads the dashboard displays, not data the bias classifier or the paper's numbers depend
on. `analysis/correlate/build.py`'s `_signature_leads`/`_tag_scope_winner`/`_scope_leads`
wrap this search and write a separate `correlations.sqlite` (one `correlation_lead` row per
`(signature, target, orientation)` reaching the floor), keyed by the signature's content
identity `(pubkey, source, r, msg_hash)`. The dashboard, given `--correlations`, `ATTACH`es it
read-only as `corr` and the correlation DAOs join `corr.correlation_lead` to `dashboard.sqlite`'s
signatures on that content key; the `analyze` build carries no `correlation_lead` table of its
own. Run `dashboard` without `--correlations` (or `BN_DASHBOARD_CORRELATIONS`) and every
correlation-backed view is simply empty (graceful degrade).

**Target families** (`targets.py`):

- **Family A — the hash menu** (`hashes.py`). The digest of a field value `X ∈
  {msg_hash, pubkey, d, r, s}` under each of MD5 / SHA-1 / SHA-256 / SHA-384 /
  SHA-512 / SHA3-256 / SHA3-512 / **Keccak-256** / RIPEMD-160 / BLAKE2b / BLAKE2s,
  plus the Bitcoin composites `hash160 = ripemd160(sha256(·))` and `hash256 =
  sha256(sha256(·))`. The menu is an explicit registry built eagerly at import: an
  unavailable digest fails loud there, never a silent drop.
- **Family D — cross-field byte matches.** The raw byte value of `pubkey` /
  `msg_hash` / `d`, matched directly (target name `cross-field`). `r`/`s` get the
  hash-menu transforms but no `cross-field` target.
- **RFC 6979 variants** (`rfc6979.py`) — the genuine `rfc6979:proper` plus three
  broken-deterministic variants; see the section below.
- **BIP340 variants** (`bip340.py`). secp256k1-only: the BIP340 nonce derivation
  `bip340:proper` (aux = 0 and aux = 1, recorded in `target_input`), `bip340:no-aux`
  (tagged nonce hash with no aux mixing) and `bip340:untagged` (plain SHA-256 of
  `d ‖ p_x ‖ msg_hash`), rendered in n-space like the rfc6979 predictions.
- **igo — inverted group order** (`igo.py`). secp256k1-only: the constants
  `m·2²⁵⁶ mod n` for `m ∈ [1, 32]`, matched by **anchored exact-tail equality**
  (`matcher.tail_match`) against a fixed `IGO_TAIL_BITS = 136`-bit tail — a nonce is an igo hit
  iff its low 136 bits are the constant zero-padded to that width (`random ‖ zeros ‖ igo-value`),
  never a free-floating or mid-nonce run. The scope's winning lead stores the full n-space
  rendering as `target_bits`. A single family — every target is `target = "igo"`, `target_input = NULL` — so
  the matched `m` is read from the winning lead's `target_bits` (the constant), not the target
  name. This is the former `igo-suffix` bias class, moved to a correlation.

**`keccak256` is genuine Keccak, not NIST SHA3.** Ethereum's `keccak256` uses
padding `0x01`; `hashlib.sha3_256` uses `0x06` — a different digest. Keccak-256 is
sourced from `pycryptodome`'s `Crypto.Hash.keccak(digest_bits=256)`, and both
`sha3_256` and `keccak256` are offered as distinct targets. A unit test pins the
known vector `keccak256("") == c5d2…a470`.

**The matcher** (`matcher.longest_match`) searches all `(nonce_offset,
target_offset)` alignments on the **8-bit byte grid** (the documented
noise-mitigation lever) — it is not MSB/LSB-anchored, because real findings embed
structure mid-nonce. At each alignment it walks the exact contiguous equal bit-run
(one differing bit ends it). The single longest run per `(sig, target,
orientation)` that reaches the floor produces one row; ties resolve
deterministically to the smallest `(nonce_offset, target_offset)`. Both
orientations (`k` and `n−k`) match independently → the `flipped` boolean.

The **igo** family is the one exception: it is matched not free-floating but by **anchored
exact-tail equality** (`matcher.tail_match`) against a fixed 136-bit tail — no grid search, no
floor, all-or-nothing (see the igo bullet above).

The floor is `DEFAULT_CORRELATION_FLOOR_BITS` (`analysis/writeback/config.py`, default 32;
`BN_ANALYSIS_CORRELATION_FLOOR_BITS` overrides). The nonce side is matched in
n-space; targets (hash digests, raw field values) stay in byte-space, while the
rfc6979 predicted nonce is rendered in n-space (a deterministic-nonce match is
value equality in n-space) — an intentional asymmetry.

The `correlate` build stamps the floor into the SQLite `build_meta`, and its
incremental resume keys only on each scope's `signature_count` — so a **changed**
floor would leave unchanged scopes' leads at the old floor while re-stamping the new
one. It therefore **refuses to resume** an existing `correlations.sqlite` built at a
different floor and fails loud: pass `--rebuild` to recompute from scratch.

**Cost control.** Targets depending only on `pubkey`/`d` — and the per-curve `igo`
constants — are per-key-constant and hoisted out of the per-signature loop
(`per_key_targets` + `igo.targets`), computed once per scope; only
`H(msg_hash)`/`H(r)`/`H(s)`, `cross-field` vs `msg_hash`, and the rfc6979 and bip340
variants are recomputed per signature (`per_sig_targets`).

**Genuine RFC 6979 is reachable from stored data.** RFC 6979's HMAC-DRBG depends on
the message in exactly one place — the `bits2octets(H(m))` term in the two priming
HMACs — and `bits2octets(H(m)) = int2octets(bits2int(H(m)) mod n) = int2octets(h mod
n)`. The stored `msg_hash = h` **is** `bits2int(H(m))`, so `int2octets(h mod n)` is the
DRBG's exact message input on every curve — including secp521r1, where the field width
(528 bits) exceeds `qlen` (521) and `h` must not be `bits2int`-truncated a second time.
RFC 6979 uses one hash for both `H(m)` and the DRBG; the signer's hash is unrecoverable
from `h`, so we hypothesise the conventional pairing — the SHA-2 whose strength matches
the curve (secp256k1 / secp256r1 → SHA-256, secp384r1 → SHA-384, secp521r1 → SHA-512). Under
that hash `rfc6979:proper` is genuine RFC 6979 — verified bit-for-bit against the RFC's
own published P-256 (SHA-256), P-384 (SHA-384) and P-521 (SHA-512) vectors. RFC 6979 is
ECDSA-only: EdDSA (own deterministic nonce) and brainpool (out of analyze scope) yield
no candidates. The other three targets are non-standard broken derivations, under the
same per-curve hash `H`:

| target | derivation |
|---|---|
| `rfc6979:proper` | genuine RFC 6979 HMAC-DRBG |
| `rfc6979:H(d\|h)` | broken-deterministic: `H(d \| h)` |
| `rfc6979:H(h\|d)` | broken-deterministic: `H(h \| d)` |
| `rfc6979:single-round-hmac-over-h` | broken-deterministic: one HMAC round |

Unit tests assert `rfc6979:proper` is produced and reproduces the RFC's published
P-256 (SHA-256), P-384 (SHA-384) and P-521 (SHA-512) vectors.

## The dashboard

The [dashboard](dashboard.md) (`python -m analysis.dashboard`, `pixi run dashboard`)
is a loopback-only **Flask** app that serves the `analyze`-built **SQLite**
read-only — the recomputed nonces, the per-break-class findings, the biased-nonce
flags + orientation, and the correlation leads. It **never touches Postgres** (only the
`analyze` and `correlate` builds do) and it renders recovered secret material, so it is loopback-only and
reached over an SSH tunnel.

## Manual-review overrides

The [eval-viewer](dashboard.md) (`pixi run eval-viewer`) writes a **manual-eval sidecar**
(`manual-eval.sqlite`) holding the reviewer's per-key accept/flag verdicts and post-hoc
**overrides** of the classifier's output (a finding's bias class / size / offset, a signature's
biased flag / orientation). Overrides are keyed by **stable content identity** — a finding by
`(pubkey, source, class)`, a per-signature override by that plus the signature's `(r, s, msg_hash)`
— not the build-local `finding_id` / `sig_id`, so a review survives a dashboard rebuild instead of
being orphaned when the ids renumber. The verdicts are pubkey-keyed and equally stable.

`paper-artifacts --overrides <sidecar>` consumes a review: it builds the dashboard fresh from
Postgres, bakes the reviewed corrections onto a **copy** (`--overridden-out`, default the `--sqlite`
sibling `dashboard-overridden.sqlite`), and reads every table/figure from that copy — the pure
`dashboard.sqlite` stays classifier-only. A correction whose key no longer resolves against the
rebuilt dashboard (the key was un-recovered or reclassified since the review) is surfaced as a build
warning, never silently dropped from a cited table. `build-artifacts.sh --overrides <sidecar>` wires
the same file through both the tables (step 3) and the scatter figures (step 4).

A review authored against the previous id-keyed schema is migrated once with `pixi run
migrate-overrides --in <old> --dashboard <authoring-dashboard> --out <new>`, which resolves each
id-keyed override against the dashboard it was authored on, drops identity overrides (they carry no
correction and would freeze old classifier output on rebuild), and copies the verdicts verbatim.

## The per-key bias scatter figures

The standalone `scatter` command (`python -m analysis.scatter`, `pixi run scatter`)
renders the paper's **per-key bias scatter** — one figure per (chain, algorithm) for the
`bitcoin` and `eth-mainnet` sources: each recovered HNP key is a row in its bias-class
band (keys ordered by earliest on-chain position), with one marker per x-axis bin sized by
that key's signature count in the bin — biased signatures as circles coloured by bias
class, unbiased ones as grey crosses. It reads the biased keys from an `analyze`-built `--sqlite`
(read-only) and each key's full signature history from Postgres `--pg-url`
(read-only); `--no-pg` skips Postgres and reads signatures from the SQLite's own
`signature` table instead (equivalent over a fresh build, since `analyze` already
persisted the recomputed nonces and block heights — use when Postgres is down or
the SQLite is known fresh). We only observe *broken* keys, so this is the temporal
distribution of the broken population, never a hit-rate.

`--x-axis` selects the x-axis:

- `height` (default) — chain-native block/slot height. Binned per source
  (Bitcoin 1 000 blocks ≈ 1 week; Ethereum 50 000 blocks ≈ 1 week).
- `time` — wall-clock time, looked up from each signature's block height via a
  local full-node JSON-RPC (`analysis.block_time`: Bitcoin `BN_BTC_RPC_URL` /
  `BN_BTC_RPC_AUTH` against a local bitcoind; Ethereum `BN_ETH_RPC_URL` against a
  local Erigon/geth). All of a source's distinct heights resolve in **one concurrent
  batch**; a single block the node can't serve is filled by **linear interpolation**
  from its fetched neighbours (block height maps monotonically to time), but a node
  that serves *no* block **fails loud** — a paper figure with a wholly-invented
  x-axis is worse than no figure. Binned at ~1 week (`ChainSpec.time_bin_days`); a
  signature with no block height stays off the x-axis under either mode.

`analysis.block_time` is the shared block-height → wall-clock helper (extracted
from `analysis.fingerprint.csv_export` so the scatter and the findings CSV share
one source of truth). It memoises `(source, height) → time` in-process; the
`--x-axis time` scatter run also loads and saves that memo to a **gitignored JSON cache**
(`analysis/.block-time-cache.json`, override `BN_BLOCK_TIME_CACHE`;
`load_cache`/`save_cache`) so repeated time-axis figure builds skip the RPC — like the
funds report's CoinGecko cache. The same helper (in-process memo only; `paper-artifacts`
does not load or save the JSON cache) feeds the paper artifacts: `findings_details/` fills
the wall-clock time of signatures whose source records none in metadata (eth carries only
a height), and `findings.tex` gains a per-group **date range** beside its block-height range
(the min/max wall-clock time over the group's signatures).

## Nonce lookup (`bn.signatures` scan)

`nonce-lookup` (`python -m analysis.nonce_lookup`, `pixi run nonce-lookup`) answers a
single ad-hoc question directly against Postgres (read-only, no SQLite build): **how many
stored signatures used a given nonce** — single occurrences included. For a *known* nonce
every matching key is recoverable (`d = (s·k − h)·r⁻¹ mod n` from one signature); the tool
reports both the signature count and the distinct-key count. Target the nonce by its
stored signature `r` (`--r <hex>`) or by a nonce scalar `--nonce` — an integer, `0x` hex,
or an arithmetic expression over `n` (the curve order), e.g. `--nonce '(n-1)/2'` — from
which `r = (k·G).x mod n` is derived (Weierstrass only; EdDSA fails loud). `--curve` is
required; matches are curve-filtered via `bn.pubkeys`.

```sh
pixi run -e analysis-writeback nonce-lookup --curve secp256k1 --nonce '(n-1)/2'
pixi run -e analysis-writeback nonce-lookup --curve secp256k1 --r <hex>
```

It is **read-only but HEAVY**: `bn.signatures` has no dedicated `r` index, so `WHERE r = X`
is served by the `(key_id, r, msg_hash)` primary key as a full **index scan** (`r` as an
Index Cond) across all 64 hash partitions of the ~10¹⁰-row heap. The query is a `GROUP BY
key_id count(*)` so a mega-key that reused one nonce millions of times collapses to a single
row — the count is **exact** (never capped) and memory is bounded by the *distinct-key*
count, not the match count. It is still a full read of a ~1 TB index that competes with the
live fleet for I/O (minutes), so run it deliberately, not on a hot loop. `--details-limit`
caps only the per-key breakdown printed (heaviest first). `--pg-url` layers flag >
`$BN_PG_URL` > the compose stack's default DSN, matching `analyze`. This is the exact-count
tool; the collision-only summary lives in the `bn.nonce_reuse` ledger
— which bounds what it records for
a mega-key and so undercounts intra-key reuse — and a lookup here does *not* read it.

## Vulnerable funds (on-demand report)

The headline [vulnerable-funds](../glossary.md) measure — the on-chain value each
recovered key controls — is **not** part of the `analyze`/dashboard build above; it is
its own separate output. It is an **on-demand, per-chain report command**,
`pixi run report-funds <chain>`
(`python -m analysis.funds <chain>`, chain ∈
`bitcoin|ethereum|gnosis|polygon|bsc|solana|cardano`), that reads the recovered keys of the
chain's curve family from Postgres — secp256k1 ECDSA + Schnorr for bitcoin, secp256k1
ECDSA for the EVM chains, edwards25519 (EdDSA) for solana and cardano — derives each key's wallet(s) on that chain (a
bitcoin ECDSA key yields **seven** script types — P2PKH, P2SH-P2WPKH, P2WPKH, P2TR, bare
P2PK in both SEC1 forms, and the uncompressed-key P2PKH; a Schnorr key's x-only pubkey is
its taproot output key → one P2TR wallet; a solana
key's address is the base58 of its 32 raw bytes → one wallet; a cardano key controls a
**payment** wallet AND a **reward/stake** wallet, credential = `blake2b224(pubkey)`), keeps
only the wallets with
transaction activity, reconstructs the three measures from the operator's local
archive (Erigon / esplora / a Solana archive node / a cardano-db-sync DB), prices them in
USD at `--as-of` (see below — the native coin always; held ERC-20 tokens only under
`--price-tokens`), and builds
a resumable **`funds-<chain>.sqlite`** — the canonical artifact (per-wallet rows + a
per-day balance series + a `build_meta` pinning chain/cutoff) — from which it prints a
summary + native per-symbol current-balance stats (min/max/avg/total, for both
all-ever-active and currently-funded wallets) and renders the **funds-over-time figures**
(PNG+PDF, native-coin only: one line per wallet, plus a value-share tail-cut of the top
wallets by all-time-high peak). No JSONL sidecar, no table, no service. Regenerate the
figures from a built SQLite without a node via `python -m analysis.funds.figures --sqlite
funds-<chain>.sqlite`.

> **The Bitcoin figure is a disclosed lower bound.** It values native BTC at the seven
> single-key script types above, derived from the compressed key for segwit/taproot
> (BIP-143 makes an uncompressed key unspendable in a witness program, so no uncompressed
> segwit variant is derived). It does **not** value other single-key-spendable encodings
> that are rarer and lower-value — P2SH-wrapped P2PK/P2PKH, 1-of-1 bare multisig, P2WSH
> single-key scripts — nor any metaprotocol overlay (Runes, Ordinals/inscriptions, BRC-20)
> riding on those UTXOs. A head-advance extend over an artifact built under an older script
> set fails loud and asks for `--rebuild` (the `build_meta` coverage tag changed), so a
> coverage change never silently under-counts an extended artifact.

Every endpoint is a flag resolving **flag > `BN_*` env var > documented default**,
so a run on an all-in-one host needs no environment:

| Flag | Default | Applies to |
| --- | --- | --- |
| `--pg-url` | `$BN_PG_URL`, else the compose stack's published DSN | every run |
| `--coingecko-url` | `$BN_COINGECKO_BASE_URL`, else the public CoinGecko API | every run |
| `--esplora-url` | `$BN_ESPLORA_URL`, else `http://127.0.0.1:3000` (the operator's OWN local esplora/electrs REST server) | `bitcoin` |
| `--erigon-url` | `$BN_ERIGON_<CHAIN>_URL` — **no default**, fails loud | EVM chains |
| `--solana-rpc-url` | `$BN_SOLANA_RPC_URL`, else `http://127.0.0.1:8899` (the operator's OWN archive, never a public RPC) | `solana` |
| `--cardano-dbsync-url` | `$BN_CARDANO_DBSYNC_URL` — **no default**, fails loud (a private DB with credentials) | `cardano` |
| `--sqlite` | `analysis/funds-<chain>.sqlite` (`analysis/funds-solana-current.sqlite` under `--solana-snapshot`) | output path, every run |
| `--rebuild` | off (resume an interrupted build) | discard + rebuild, every run |
| `--jobs` | `1` (serial) | concurrent per-key gather workers — size to the archive's connection budget, not the CPU count; every run |
| `--price-tokens` | off (held ERC-20 tokens left unpriced) | opt-in ERC-20 USD pricing, EVM chains |
| `--figures-dir` | `analysis/funds-<chain>-figures` | funds-over-time figure output, every run |
| `--tail-share` | `0.99` | non-trivial-figure value-share cut (0, 1], every run |

`--erigon-url` is the one endpoint with no default: each EVM chain's archive listens
on its own port, so a baked-in URL would be wrong for three of the four chains. The
CoinGecko **API key** stays env-only (`BN_COINGECKO_API_KEY`, optional — a secret does
not belong in `argv`), as does the `BN_ERIGON_TRACE_NAMESPACE` escape hatch. Run
`pixi run -e analysis-writeback report-funds --help` for the live surface.

By default only the **native coin** is priced in USD; held **ERC-20 tokens** are left
unpriced (`usd_rate` NULL, excluded from USD totals) unless `--price-tokens` is passed,
because each held token costs its own CoinGecko contract-resolution + history call. Native
pricing is unaffected either way, and an unpriceable token is always excluded rather than
guessed — so the token USD total is a lower bound even with `--price-tokens` on.

```bash
# all-in-one host, no env needed:
pixi run -e analysis-writeback report-funds bitcoin --as-of 2026-06-30
# an EVM chain must name its archive:
pixi run -e analysis-writeback report-funds ethereum --erigon-url http://127.0.0.1:8545
# solana dials the operator's own archive (loopback default); needs a Solana archive node:
pixi run -e analysis-writeback report-funds solana --as-of 2026-06-30
# cardano reads a cardano-db-sync DB (no default; a private DSN):
pixi run -e analysis-writeback report-funds cardano --cardano-dbsync-url postgresql://.../cexplorer
```

> **Solana has two modes.** The default (`--solana-rpc-url`, loopback) folds each key's
> full genesis→head signature history over a Solana **archive node** — a pruned or public
> node cannot serve that history, and the report fails loud if the node is absent.
> Alternatively, `--solana-snapshot <solana-balances-<slot>.sqlite>` runs a
> **current-balance-only** report off an offline account snapshot, needing no archive node.
> `build-artifacts.sh` uses that mode automatically: it builds the artifact from the newest
> mainnet full snapshot (`scripts/solana-snapshot-balances.py`, downloading + distilling
> into a scratch dir named by `$BN_SOLANA_SNAPSHOT_WORKDIR`, and rebuilding only when a
> newer snapshot slot is available). Because a snapshot is point-in-time, a pin selects an
> existing local artifact rather than downloading: `--funds-cutoffs solana=<slot>` uses the
> local `solana-balances-<slot>.sqlite` and fails loud if it is absent (the public
> entrypoints cannot fetch a historical slot), and `--funds-as-of` uses the newest local
> artifact without downloading.

> **Cardano needs a full cardano-db-sync DB** reachable at `--cardano-dbsync-url`. The
> build **fails loud** on a `--prune-tx-out`/`--bootstrap` db-sync (spent outputs are
> deleted / never inserted, silently understating volume/peak) and on a db-sync whose
> **per-key columns are unindexed** (`tx_out.payment_cred`, or `address.payment_cred` on a
> db-sync with the `address` table, and the reward-side `addr_id` columns — stock db-sync
> ships almost no secondary indexes, so create them: `CREATE INDEX ON tx_out (payment_cred);`
> (or `ON address (payment_cred)`) and the `reward`/`reward_rest`/`withdrawal` `addr_id`
> indexes). Ensure db-sync is **fully synced to tip** before a run. Two caveats
> are surfaced inline in the report output: the reconcile is a **within-db** consistency
> check (weaker than the other chains' external oracle — the independent `cardano-cli`
> cross-check is deferred), and the payment total **excludes Byron-era outputs** (a
> Shelley-era lower bound). Deploying db-sync is a prerequisite the stack does not
> provision.

> **Runes current-holdings snapshot (Bitcoin).** `report-funds bitcoin --runes-snapshot`
> values the Runes fungible tokens recovered Bitcoin keys hold **right now**, read from a
> local `ord --index-addresses --index-runes` server (`--ord-url`, loopback default — the
> operator's OWN node, never a third-party explorer). It is **current-holdings only**
> (`measures_complete=False`, no volume/peak, no per-day series) and **head-only**
> (`--as-of` / `--cutoff-block` are rejected), exactly like `--solana-snapshot`; it writes
> its OWN artifact `analysis/funds-bitcoin-runes.sqlite` (never the historical
> `funds-bitcoin.sqlite`). Why head-only: `ord` drops a spent output's rune balance, so a
> historical-cutoff / volume / peak fold cannot be reconstructed from per-output queries —
> a current snapshot is the honest measure within the local-node trust boundary. USD is a
> lower bound: runes are left unpriced (`usd_rate` NULL) unless `--price-runes`, and
> CoinGecko lists only a sparse set (DOG•GO•TO•THE•MOON and a few more), so the rune USD
> total is DOG-dominated. `ord` is a re-derivation/indexer, so — like cardano-db-sync — its
> trust posture is weaker than a first-party node reconstruction, surfaced inline in the
> report. The `ord` `/address` parser, the `/rune` id+divisibility resolver, the exact
> decimal→base-units reconstruction, and the indexed-height cutoff are implemented and verified
> against a pinned local `ord 0.29.0` (`--index-runes --index-addresses`). `--price-runes` prices
> each held rune via CoinGecko's `ordinals` asset platform (the rune id `block:tx` is the verbatim
> contract — e.g. `840000:3` → `dog-go-to-the-moon-rune`); an unlisted rune stays NULL. CoinGecko
> lists only ~14-16 runes, and a few listed ones (e.g. RSIC•GENESIS•RUNE) carry no `ordinals`
> contract mapping and also stay NULL — so the rune USD total is a disclosed, DOG-dominated lower
> bound. Pricing uses the most recent **settled (final)** date (yesterday UTC), not today: today's
> CoinGecko snapshot is non-final, so a held-but-illiquid listed rune with no price *that day* would
> be ambiguous and abort the run; a settled date makes it an authoritative NULL instead (≈1-day
> stale price, inside CoinGecko's free 365-day window — disclosed in the report caveat).

> **Inscriptions current-holdings snapshot (Bitcoin).** `report-funds bitcoin
> --inscriptions-snapshot` counts the ordinal inscriptions recovered Bitcoin keys control **right
> now**, read from the same local `ord` server (`--index-addresses --index-inscriptions`,
> asserted up front). Same
> separate-artifact / head-only / current-holdings rules as `--runes-snapshot`: it writes its OWN
> `analysis/funds-bitcoin-inscriptions.sqlite` (never the historical `funds-bitcoin.sqlite`). It is
> **count-only** — one row per held inscription (`balance=volume=max=1`, `decimals=0`,
> `measures_complete=False`) and `usd_rate` always NULL: ordinals have no on-chain fungible price and
> no CoinGecko feed, so the snapshot reports *how many* inscriptions a key holds (and which ids),
> never a guessed USD value.

### The cutoff (`--as-of`)

The flag answers two different questions, resolved by two different paths:

- **Omitted — "as of now".** The chain **head** is the answer, read directly (no
  timestamp search). The report's as-of is the **head block's own date**, not today's:
  a node lagging days behind surfaces as an older as-of rather than stamping today's
  date on stale funds. This run is not reproducible by construction — the head moves.
- **`--as-of <date>` — a pinned cutoff.** The highest block at or before end-of-day
  UTC on that date, found by timestamp search, with USD priced at that date. A re-run
  reproduces it. If the node cannot cover the requested date (its head is older), the
  run **fails loud** rather than silently measuring an earlier block. A future date is
  rejected outright.

`--cutoff-block <N>` (mutually exclusive with `--as-of`) pins the cutoff to an exact
block instead — height for Bitcoin/EVM, slot for Solana, `slot_no` for Cardano — and
takes the as-of date and USD pricing from that block's own timestamp.

Do not pass today's date to mean "now" — end-of-day today has not happened, so it
resolves past the head and fails loud. Omit the flag instead.

Both the summary and the SQLite's `build_meta` record the **cutoff block** alongside
the date, because the date alone does not identify a measurement: a head run and an
`--as-of` run on the same day measure different chain states under the same label.

**A default run between 00:00 and 00:35 UTC fails loud.** CoinGecko's `/history`
serves the given date's own 00:00 UTC snapshot, published ~00:35 UTC that day, so
before publication there is no rate for today — and "not published yet" is
indistinguishable on the wire from "unlisted asset", which the client would
otherwise cache as a permanent `null` and silently understate every later run's USD
totals. It raises `PricingError` instead. Retry after 00:35 UTC, or pass `--as-of`
with a past date. Only a *final* (strictly past) date is cached at all.
