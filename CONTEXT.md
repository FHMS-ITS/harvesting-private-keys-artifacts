# Attack-worker domain

Canonical vocabulary for the attack pipeline: the math/attack-logic core, the pipeline that feeds it (ingest, scheduling, result handling), and the read-side analysis layer..
I/O surfaces (RabbitMQ payloads, DB rows, proto wire types) live in `docs/reference/`.

Use the entry's terms exactly, no synonyms.

## Language

### Nonce

**Nonce** (`k`):
The per-[[signature]] random scalar used at signing time.

### Bias

**Bias**:
Structural property of the signing nonces that leaks information about the private key. Fully described by three orthogonal axes: **bias size**, **bias position**, and **bias type**.

**Bias size**:
The bit-width of the leaked portion of each nonce. An integer in `[1, nbits]`. `bias_size` in code and DB columns.

**Bias position**:
Where the bias sits in the nonce. `prefix` (high-order bits) and `suffix` (low-order bits) are the two *ends*; `offset` (with a `bias_offset` bit value) is an *interior* window — a shared run starting `bias_offset` bits from the LSB, flanked by unknown bits on both sides, solved by the EHNP construction. Prefix and suffix are the degenerate offsets (suffix = 0,
prefix = `N − size`). 

**Bias type**:
What is posited about the biased bits: `zero` (known to be zero) or `common` (an unknown but identical value across every nonce in the bundle). 

**Bias class**:
A `(bias type, bias position)` pair. Four *end* classes (`zero-prefix`, `zero-suffix`, `common-prefix`, `common-suffix`) plus two *interior* classes (`zero-offset`, `common-offset`), each parameterised by a `bias_offset`.

### Inputs

**Signature**:
One signed message — the triple `(h, r, s)` plus provenance metadata. Curve and signature algorithm live on the enclosing **bundle**, not the signature.
_Avoid_: sample (reserved for [[HNP sample]]).

**msg_hash** (`h`):
The integer that enters the HNP equation for one [[signature]], **per-algo** (the consumer keys off the bundle's algorithm): ECDSA `bits2int(H(m))`; Schnorr the message hash `h` the challenge consumes; **EdDSA** the *precomputed challenge* `e = H(R_enc‖A_enc‖M) mod L` itself (precomputed by the extractor). 
Stored big-endian at the curve's field width (or the EdDSA encoding width, 32/57), validated at the API boundary. The companion `r` field is likewise per-algo: `(k·G).x` (ECDSA), the field x-coordinate of `R` (Schnorr), the compressed nonce point `R_enc` (EdDSA).

**Bundle**:
The set of [[signature]]s for a single target pubkey, plus the curve, algorithm, pubkey, [[source]], and bundle-level `pubkey_metadata` (key-level provenance → `bn.keys.metadata`). Per-[[signature]] `metadata` (and EdDSA's `eddsa_nonce_hash`) live on each signature, not the bundle.

An extractor submits one to `IngestService` per `SubmitRequest` — exactly one [[source]], all signatures sharing `(curve, algo, source)`. Unqualified "bundle" means this ingest bundle; the worker's attack set is a window of a [[Job]]'s embedded snapshot, not a bundle (see [[Job]] / [[scope]] / [[window mode]]). _Avoid_: signature bundle, sample set.

**Source**:
The producing system for a [[bundle]] — `bitcoin`, `ethereum`, `dnssec`, … — a string registered in `bn.sources`, required on every bundle at submit time.
**One source per producer**; sub-source variants (Schnorr vs ECDSA, TLS 1.2 vs 1.3, EIP-7702 inner vs outer) live in per-[[signature]] metadata. 
**Each chain is its own source** (mainnet, Gnosis, Polygon, BSC; Litecoin, Dogecoin,
Bitcoin Cash, …) — sub-chain distinctions stay in metadata. 

**normalized**:
A boolean property of a [[source]] (and, independently, of a tuned [[attack params]] row) describing nonce **orientation**. `true`: the signer applies the scheme's `±k` convention — **low_s** for ECDSA (`s ≤ n/2`), **even-Y** `R` for normalized Schnorr (BIP340). 
`false` (**raw**): neither, so the nonce keeps its one-sided as-signed orientation. 
Set true on a source that produces both normalied and non-normalized signatures. 
Drives the dup-`r` recovery enumeration and, via the scheduler, the [[centering]] / [[reconcile orientation]] flags. 

The **scheduler** resolves the orientation per crossing bias class: a zero attack uses the row matching the source's `normalized`, a common/offset attack the raw row. Offset never centers nor reconciles. See [[centering]] and [[reconcile orientation]].

**Signature count**:
The lattice dimension `N` the worker attacks in one [[attempt]] — a window of `N` consecutive [[signature]]s sliced from the [[Job]]'s embedded snapshot (`sigs[offset..offset+N]`, oldest-anchored for a base `none` attack; see [[window mode]]). `N` is the cell's `signature_count`, carried inline on the job's `AttackParam` and pinned by the [[attack params]] / [[param model]], not by the bundle's total size. The HNP-sample count is `signature_count − 1` with [[eliminate alpha]] on. _Avoid_: sample count, bundle size, m.

**HNP sample**:
One `(a_i, t_i)` pair derived from a signature. The HNP solver consumes HNP samples.
_Avoid_: bare "sample"

### Lattice

**HNP instance**:
A fully built Hidden Number Problem: the [[HNP sample]]s plus the modulus, the bound `X`, the embedding factor `τ`, the centering shift, and the [[basis]] derived from them. One bundle yields one HNP instance per attack-params row that targets it. 

**Basis**:
The integer matrix whose rows generate the [[HNP instance]]'s lattice. Produced by the Kannan-embedding construction, consumed by [[reduction]].
_Avoid_: lattice (the integer span, not the matrix).

**Bound** (`X`):
The magnitude bound `2^klen` on each `|k_i|` after centering, where `klen = nbits − bias_size`. 

**Embedding factor** (`τ`):
The Kannan-embedding scaling constant — `ceil(2^(klen−1) / sqrt(3))`.

**Centering**:
HNP construction option: centre each `a_i` so the unknowns satisfy `|k_i| < X/2` instead of `0 < k_i < X`. 
**Derived, not stored**: true iff `zero` bias, prefix/suffix, and `!normalized` — a `normalized` `±k` nonce is already centred, so re-centring breaks it; `common` and `offset` never centre. The scheduler stamps the per-param flag. 
_Avoid_: recentering

**Reconcile orientation**:
A per-param boolean the scheduler stamps on the `AttackJob`, turning on the worker's **bounded orientation brute-force**. 
`true` iff a `normalized` source attacks a **common** prefix/suffix bias. The worker enumerates sign assignments over the orientation-ambiguous samples (bounded to 3), accepting the first whose [[predicate]] passes. The ambiguous set differs by algo: ECDSA `{i : s_i < n/2}` (the `s > n/2` samples anchor), Schnorr **all** samples (every published `R` is even-Y) — capping recoverable normalized Schnorr common at `count = 3`. Never set for zero (the centred lift handles it) or offset (its window does not survive negation).

**Eliminate alpha**:
HNP construction option: fold the last [[HNP sample]] into the rest to drop α from the basis, shrinking the lattice dimension by one. A boolean on the [[attack params]] row, **on at every standard-HNP (prefix/suffix) row**.
Standard-HNP-only: offset (EHNP) rows retain α and read the key off a single short vector.

### Solving

**Reduction**:
A lattice basis-reduction algorithm — LLL, BKZ, or flatter. Takes a basis, returns a basis of the same lattice with shorter, more orthogonal vectors.
The Rust `Reducer` trait is the impl-side noun for a concrete reduction.
_Avoid_: solver (the reduction is *part of* the [[solver]]).

**Solver**:
uSVP-with-predicate: run a [[reduction]] over an HNP basis once, iterate the resulting rows, return the first one a [[predicate]] accepts. 

**Predicate**:
The boolean check on a [[candidate α]] that stops the [[solver]]: `α·G == pubkey` (ECDSA) or its x-only / even-Y variant.

### Configuration

**Attack params**:
The record pinning everything the math layer needs for one [[attempt]] *except* the [[bundle]]: `(curve, algo, bias class, bias size, signature count, normalized, reduction, reduction params, eliminate alpha)` plus the derived `centering` / `reconcile orientation` flags. Computed by the scheduler and carried inline on the `AttackJob`. 
`(bias class, bias size, signature count, normalized)` is the attempt-ledger natural key; the row is self-describing (no `attack_params_id`).

**Avg time seconds**:
The average wall time of a [[reduction]] on a [[basis]] built from **unbiased** signatures at a [[cell]]'s `(signature count, bias size, reduction)` geometry — the cost of an attempt that recovers nothing, the fleet's dominant per-attempt cost. A time-to-fail.

**Cell**:
One `(curve, algo, bias class, normalized)` coordinate — the unit the [[calibrator]] derives a `bias_loss` for. The `normalized` dimension is meaningful only for a zero prefix/suffix cell; common and offset cells are raw-only.

**Calibrator**:
The `tools calibrate` subcommand. For one [[cell]] it measures, at the cell's smallest (hardest) [[bias size]] `--min-bias`, the smallest [[signature count]] that recovers 100% of synthesised [[planted bundle]]s, then inverts the [[param model]] count formula to that cell's `bias_loss` — running the *production* math layer. One single-anchor measurement per cell, exact at the recovery wall and conservative above it. Cells run sequentially in one process (fplll is not thread-safe); parallelise across invocations.
_Avoid_: tuner, optimizer

**Param model**:
The closed-form leak→count overhead law, evaluated **in the Go scheduler** ([`internal/params`](internal/params/formula.go)) — no materialized grid. Per [[cell]]: `signature_count = ceil(nbits / (bias_size − bias_loss))`, +1 signature for a `common` bias, clamped up to the class floor (2 zero, 3 common) — that count is the bias's *breakover*. `Feasible()` emits a **collapsed breakover frontier**: per bias class, one representative per distinct breakover — the smallest bias, which subsumes every larger one at that count — scheduled at its breakover, for breakovers newly in `(watermark, currentCount]`. The config-mode [[scheduler source]]: [`config/attack-params.json`](config/attack-params.json) is a declarative per-`(curve, algo, bias-class)` selection where the [[calibrator]] writes each present cell's `bias_loss` + `min_bias` — presence schedules the cell, absence opts it out.

**Scheduler source**:
The global choice of where the scheduler gets [[attack params]] — `config`, `tuned` (deprecated), or `off`, set on the ingest worker.
`config` computes the [[param model]] from `config/attack-params.json` (no DB rows); 
`tuned` (deprecated) reads seeded `bn.attack_params` frontier rows; 
`off` disables auto-scheduling entirely (ingest and nonce-reuse recovery continue).

**Overhead**:
A [[cell]]'s signature_count as a multiple of the information floor: `overhead = signature_count · bias_size / nbits` (≥ 1). The [[param model]] fits it as a pole at the recovery wall decaying to 1 for large leaks; the fit is empirical.

**Planted bundle**:
A [[bundle]] the [[calibrator]] synthesises from a known private key, signing with nonces that carry a prescribed [[bias]] — the [[α]] is chosen, not recovered, and the calibrator checks whether the attack re-derives it. Calibration-only.

**Trial**:
One run of the attack against one [[planted bundle]] at a candidate [[signature count]] (the calibrator's `--trials` per count) — a single success/failure draw.

**Success threshold**:
The fraction of [[trial]]s a candidate [[signature count]] must recover the planted key on to count as workable. 

### Action

**Attack**:
The abstract method — biased-nonce private-key recovery via HNP + lattice reduction. Prose only ("our attack"); never the noun for one concrete try — that is an [[attempt]].

**Attempt**:
One concrete try of the attack: one target pubkey, one signatures snapshot, one [[attack params]] row, one [[outcome]]. The scheduler schedules one attempt per newly-feasible breakover rung.
_Avoid_: attack, run, recovery (a successful outcome, not the try).

**Attempt ledger**:
The ClickHouse `bn.attempts_ledger` — the single complete per-cell record of every [[attempt]] of *every* [[outcome]] (an `AggregatingMergeTree` that sums cost
and takes `min(outcome)`, so a cell that ever succeeded reads SUCCESS). It carries cost, dedup, and observability. The authoritative *break* for a SUCCESS lives separately in `bn.keys` + `bn.key_break_class` (co-written by the result-handler). A ledger SUCCESS with no matching `bn.key_break_class` row is an error. 

**Job**:
The attempt-carrying unit. The schedule-dispatch worker emits one job per (pubkey, [[scope]], cell): a single [[attack params]] `AttackParam` plus the embedded windowed [[signature]] snapshot for that cell's [[window mode]] plan (embedded per cell, not per count crossing). The worker attacks each window in the snapshot first-success-wins and stops at the first success. A job is not the wire unit: jobs travel K-per-message inside a **job batch** (`AttackJobBatch`) on `attack.scheduled`, results inside an `AttackJobResultBatch` on `attack.result`.

**Job batch**:
The wire envelope on `attack.scheduled` — 1..K jobs bundled into one broker message (`AttackJobBatch`) so the single-threaded worker amortizes its publisher-confirm + feed-ack across the batch and the broker's per-message delivery fan-out drops ~K×. Bounded by a job count (`BN_SCHEDULE_JOBS_PER_MESSAGE`), a cumulative reduction-compute budget, and the per-shard byte cap. The result twin is `AttackJobResultBatch` on `attack.result`.

**Scope**:
The axis along which a [[job]] selects signatures from `bn.signatures`:
*per-source* (`source = <registered>`) or *pooled* (`source = '@pooled'`, across every source the pubkey touched). The pooled scope activates once a pubkey is observed on ≥ 2 sources.

**Experiment**:
An operator-named campaign of *imperatively*-dispatched [[attempt]]s — the on-demand counterpart to the automatic scheduler. `bn experiment run` names the cells directly (type, position, offset(s), bias, count, [[window mode]]) and fires them against an already-ingested population, bypassing the watermark/collapse frontier; its results land in the same `bn.keys`/`bn.key_break_class` as scheduler output, with provenance in `bn.experiments`. In the default `none` mode it skips a cell already in the [[attempt ledger]]; the windowed modes (`step`/`slide`) deliberately re-attack, folding results cumulatively.

**Window mode**:
The per-target windowing policy. A window is `N` consecutive signatures by `ingest_seq`, oldest-anchored; `N` is the cell's breakover [[signature count]]. 
`none` = the single oldest-N window (the base attack); 
`step` = every `S`-th window (uniform thinning, `--stride S`, `S ≥ 2`); 
`tile` = disjoint non-overlapping `N`-windows (`0, N, 2N, …`); 
`slide` = every window (complete coverage); 
`tile2` = `tile` plus the half-offset tiling (`N/2, 3N/2, …`) — catches a biased episode that straddles a tile border; the forward overlapping-tiling policy; 
`tilehalf` = the half-offset tiling only (the one-time retroactive delta). 
Stored on `bn.attack_targeting.window_mode` per `(source, bias_type, position)` and applied three ways: live as each key crosses breakover, retroactively by `bn schedule`, and imperatively by `bn experiment --window-mode`. `bn schedule --window-mode` can also override the stored mode for one run without mutating targeting (the `tilehalf` backfill lever). 
`@pooled` carries no stored row — its mode is derived per key from the union of its constituent sources'.

**Shared-pool job**:
One `AttackJob` per `(pubkey, source)` carrying the union [[signature]] pool ONCE with a
per-cell [[window mode|window plan]], each cell slicing that one embedded array — the C→1
fleet-feed dedup. BOTH windowed producers build it: the live schedule-dispatch worker
(per band, cursor-bounded) and `bn schedule` (whole-history retroactive) collect a key's feasible
cells across its breakover thresholds and bundle them through the SAME joint chunker into
shared-pool jobs, so a newly-scheduled signature is embedded once, not once per cell (~75% fewer
windowed feed bytes on the big sources); the schedule jobs are coverage-equivalent to the live path.
(`bn experiment` stays the single-cell degenerate producer.) A cell whose backing signatures were
all deleted after scheduling is omitted, never emitted with an empty window plan (the worker's
fail-loud tripwire) — though `bn schedule`, reading immutable history, treats any such stale window
as ingest drift and fails loud instead of dropping it. **Boundary overlap** is the small accepted residual — signatures re-embedded across
two chunks of the same key when its bundled windows exceed a per-job cap, metered by
`bn_schedule_dispatch_boundary_overlap_sigs_total`. _Avoid_: pooled job (that is the `@pooled`
cross-source axis, unrelated); multi-cell job (fine in prose).

**Outcome**:
The result of an [[attempt]]: `success` (a [[recovered private key]]), `failure` (the [[solver]] completed without a key), or `error` (the attempt could not run to completion).

### Recovery

**hidden number, α (alpha)**:
The hidden scalar in the [[HNP instance]] — by construction the target's private key. Math-layer noun. _Avoid_: secret, secret scalar.

**Recovered private key**:
A candidate α the predicate has accepted — the target's private key. Proto: `AttackResult.recovered_private_key`.

### Analysis (read-side)

Read-side researcher/forensic tooling turns recovered keys into the empirical results, built on demand by `analyze` (`pixi run analyze`): it recomputes each key's nonces, classifies the bias with the exact decoupled classifier, and writes both into a **SQLite** file the loopback-only Flask dashboard serves. The exhaustive correlation-lead hunt is separate — the standalone `correlate` command, whose `correlations.sqlite` the dashboard ATTACHes. The [[cutoff]] below is the view the paper reports as of.

**Cutoff**:
The wall-clock instant `T` fixing a reproducible view for analysis: signatures filtered to `received_at ≤ T`, attempts to `completed_at_ms ≤ T`. The paper cites a fixed `T`; an on-demand run uses the latest valid `T`. A cutoff is valid only at or behind the [[settled frontier]] — otherwise it under-counts work in flight. Reproducible because `bn.signatures` `UNIQUE (key_id, r, msg_hash)` admits one row per content tuple. A cutoff over the [[attempt ledger]] + `bn.signatures` suffices (`bn.keys.status` is a derived index). `ingest_seq` is per-process-monotonic, **not** the cutoff axis. 

**Settled frontier**:
The most recent `received_at` such that every signature ingested at or before it has had all its triggered attempts completed and recorded in the [[attempt ledger]]. Because every stage runs out of order (competing consumers, ~1000 workers), it is bounded by the *oldest still-in-flight job*, tracked continuously so it is queryable without pausing ingestion. 

**Orientation**:
For a recovered nonce, which of `{k, n−k}` was the true signing nonce. The confirmed [[bias class]] + [[bias size]] disambiguate: a bias cannot hold for both `k` and `n−k`, so the orientation whose bits fit is the true nonce. A nonce where neither fits is *orientation-ambiguous* — both variants are kept. For a raw (`!normalized`) [[source]], orientation is trivially known.

**IGO** (`igo`):
A [[correlation]] (**not** a [[bias class]]) observed on secp256k1: a nonce of the form `random ‖ zeros ‖ m · 2²⁵⁶ mod n` for integer `1 ≤ m ≤ 32` (IGO = *inverted group order*), `m` varying per signature. Only `m ∈ {1, 2}` seen in the wild; the correlation hunt sweeps to 32. The classifier reports whatever empirical bias the nonce set exhibits (a shared `m` across the key reads as `common-suffix`; a varying `m` leaves only the central zero band, read as `zero-offset`). The igo structure itself surfaces as a single `igo` correlation lead (`analysis.correlations.igo`, `target = "igo"`), matched by anchored exact-tail equality against a fixed 136-bit tail — a nonce hits iff its low 136 bits are the constant zero-padded to that width; the matched `m` is recoverable per signature from the lead's target constant.

**Classification**:
A per-break-class record from independent, empirical characterisation (`analysis.classification.classify`): the observed class is derived from the recovered nonces and **decoupled** from the attack's recorded parameters (now provenance only). A key accumulates a multi-cause **profile** (`bn.key_break_class`) — `analyze` emits one classification per class the key broke under. Each is a [[bias class]] (four end + two `*-offset`), a non-bias structural cause (`duplicate-nonce`, `k-equal-d`, `shared-nonce`, `small-nonce`, `nonce-is-hash`, `k-equal-qx`, `k-equal-qy`, `small-private-key`; no `pattern_len`/`m`, NULL [[significance]]), or `unknown` — plus [[shared pattern]], observed bias size, per-nonce [[orientation]], and a [[significance]] score. The winning [[attempt]]'s replay blob (`bn.key_break_class.replay`) anchors orientation; size and subset are chosen to maximise [[significance]], so an under-recorded seed is refined (e.g. `zero-prefix`→`common-prefix`) while a genuine contradiction (recorded bits do not hold across the nonces) sends the key to the review queue. See [docs/reference/analysis.md](docs/reference/analysis.md).

**Small private key** (`small_privatekey`):
A break class (`bn.key_break_class` class 9) where the **private key itself is small** —
`min(d, order−d) < 2³²` — so `Q = d·G` lands in the small-nonce Bloom filter (which holds `x(k·G)` /
`encode(k·B)` for every `k < 2³²`). Detected at ingest by probing the **public key** (not a nonce)
against the already-loaded filter, confirmed by BSGS, and recovered verify-gated — no signature, no
HNP. Distinct from [[small nonce]] (a small *nonce* in one signature) and `k-equal-d` (a nonce that
equalled the key): this is a generation-time weakness of the key, so it wins the reported cause over
every nonce-derived break when a key exhibits several. All six Bloom curves; EdDSA small-`dlog` is
negligible but not impossible.

**Shared pattern**:
The common bit-string across a key's cleanly-oriented biased nonces — the maximal fixed run: longest common prefix (prefix bias), suffix (suffix bias), or interior run (offset bias). Its content sets the [[bias type]]: `common` if it contains a 1-bit, else `zero`. For `duplicate-nonce` it is the full reused `k`. Its length `pattern_len` and the oriented-nonce count `m` feed [[significance]]. 

**Significance**:
The corroboration score `2^(−pattern_len·(m−1))` — the probability that `m` cleanly-oriented nonces share a `pattern_len`-bit pattern by chance. Never gates [[classification]] (a successful attempt already proves the bias); a reportable confidence and a [[review queue]] trigger. 

**Correlation**:
A byte-range match between a recovered nonce and a derived or external target. Families: **hash-derived** (`H(X)` for `X ∈ {msg_hash, pubkey, d, r, s}` over a wide hash menu), **cross-field** (nonce byte-ranges vs `pubkey`, `msg_hash`, or `d` bytes), and the **RFC 6979** deterministic nonce and variants. 
A correlation is a *lead* for human review; a configurable minimum match length is only a noise floor. 

**Vulnerable funds** (`vulnerable-funds`):
The on-chain value controlled by a recovered key — the headline enrichment measure, in native units and USD at a [[cutoff]]-dated rate, as three figures: **balance at the cutoff**, **total volume** (cumulative received), and **max balance** (peak ever held). Sourced from local archive infrastructure (Erigon for EVM, esplora/electrs for Bitcoin), never third-party explorers; only the USD rate is external (CoinGecko, pinned by date). Covers value-bearing [[source]]s, active wallets only, computed on demand per chain by `pixi run report-funds <chain>` — a stdout summary + JSONL report, not a stored table. See [docs/reference/analysis.md](docs/reference/analysis.md).
