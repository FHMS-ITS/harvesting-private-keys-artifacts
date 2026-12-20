# Recovered-keys dashboard (`pixi run dashboard`)

A standalone interactive dashboard — **not** Grafana — that reads an
[`analyze`](analysis.md)-built **SQLite** file and renders recovered secret material
for inspection: recovered private keys, recomputed signing nonces, per-signature bias
flags, and correlation leads. It is a loopback-only **Flask** app
(`python -m analysis.dashboard`, `pixi run dashboard`), plain server-rendered (no
htmx, no CDN), and it **never touches PostgreSQL** — the on-demand
[`analyze`](analysis.md) command is the sole Postgres reader.
The old `bn dashboard` Go service and the live `bn.analysis_*` tables it read are
gone (migration 0039).

Because it exposes secrets, it is **loopback-only** — that bind is its sole
protection. It adds no authentication (out of scope) and logs no secret
material.

## The analyze SQLite source

The dashboard opens the SQLite **read-only** (`mode=ro`) on every request, so it can
never mutate the analysis. The file is built by [`pixi run analyze`](analysis.md); its
schema (authority: `analysis/analyze/store.py`) is:

| Table | Grain | Holds |
|---|---|---|
| `build_meta` | singleton | The "built at *T*, *N* keys" banner + the run's `floor_bits`. |
| `key_scope` | one per recovered `(pubkey, source)` | Curve/algo, recovered private key, signature count, the `analyzed_at_signature_count` incremental watermark, the derived `exhibits_reuse` fact, and the key's earliest on-chain placement `first_seen_time` / `first_seen_height` (independent per-field mins over the scope's **own-source** signatures — block height/time are chain-native, and a scope reads its pubkey's cross-source `key_id` union; `first_seen_height` is the "created" position the temporal figures plot). |
| `finding` | one per `(pubkey, source, class)` | One classifier result: `class` code + `bias_class`, bias size / position / offset, shared pattern, `needs_review` + reason, and (HNP only) the stepping-window sweep `window_offset` (0 = oldest-N window; `NULL` = a historical migration-0038 blob that predates it, or a non-HNP class). |
| `signature` | one per scope signature (ordered) | The stored `(r, s, msg_hash)`, its recomputed `nonce`, its own `source` (a scope reads its pubkey's cross-source `key_id` union, so this may differ from `key_scope.source`), and its on-chain placement `block_time` (unix seconds) / `block_height` (block number or slot) — parsed per-source from `bn.signatures.metadata` ([`analysis.analyze.temporal`](analysis.md#the-analyze-command)); either is `NULL` when the source records none. |
| `signature_finding` | per `(finding, signature)` | Whether the signature is biased under that finding + its orientation. |

Correlation leads are **not** in this file. They live in a separate `correlations.sqlite` written
by the standalone `correlate` command (one `correlation_lead` row per `(signature, target,
orientation)` reaching the floor, keyed by the signature content identity
`(pubkey, source, r, msg_hash)`; authority `analysis/correlate/store.py`). The dashboard
`ATTACH`es it read-only as `corr` when started with `--correlations` (see [Read-side
analysis](analysis.md#structural-correlations)).

A scope carries **several** findings — a recovered key accumulates a multi-cause
vulnerability profile — and
the classifier that produced them is the exact, decoupled one;
see
[Read-side analysis](analysis.md). Because it is a plain SQLite file, an operator can
also query it directly.

## Views

Plain server-rendered pages; every route carries the build banner, and a missing or
un-built SQLite renders a friendly error page rather than a stack trace. Filter /
search / sort / pagination are GET query params applied server-side by the
`analysis.analyze.store` DAO (nothing large is held in the browser — some scopes have
~50k signatures, so the detail signatures table paginates too).

**Correlation-backed views need a correlations file** — `GET /`'s "largest correlation"
column, `GET /key/{scope_id}`'s correlation leads, and `GET /pubkey/{hex}/leads` read
`corr.correlation_lead` from the `correlations.sqlite` ATTACHed via `--correlations`, joined to
the signatures on `(pubkey, source, r, msg_hash)`. Started **without** `--correlations` those
views are empty and a "correlations not loaded" badge shows in the header (so an empty view is
never mistaken for a real zero); see [Read-side analysis](analysis.md#structural-correlations).

| Route | View | Shows |
|---|---|---|
| `GET /` | Recovered-keys list | **One row per recovered pubkey** (sources aggregated), with its per-source **cause tags** (each HNP tag carrying its bias size) and its single **largest correlation** inline (with an n-space nonce **alignment** view). Filters: the coupled **(source × cause)** require/exclude/**exact** chips, **curve** and **algo** facets, pubkey-hex-prefix search, the correlation **modes** (rfc6979-last-nonce / ≥N-bit private-key, which compose with the other facets), and the review-only toggle. Sortable columns, pagination. |
| `GET /key/{scope_id}` | Per-key detail | The scope's signatures and their recomputed nonces, each finding's bias class / observed size / position, which signatures are biased and their orientation, correlation leads, and the recovered private key. Paginated. |
| `GET /pubkey/{hex}/leads` | Correlation-leads expand (partial) | One lazy-loaded page of a pubkey's correlation leads, ranked longest-first — fetched by the list's "all leads" expander (a plain `fetch`, no framework). |
| `GET /stats` | Statistics | The recovered-population breakdown by recovery cause, bias class, curve, and algo. |
| `GET /sql` | Read-only SQL console | Ad-hoc **SELECT / WITH** queries against the analyze SQLite, plus a schema infobox. A text gate + a SQLite authorizer deny every write / DDL / PRAGMA / ATTACH, results are row-capped, and errors are friendly — but query output **renders raw recovered secrets**, so it lives under the same loopback-only exposure model below. |

## Security — loopback only

The dashboard renders **raw recovered private keys and nonces**. Its only
protection is that it is unreachable off-box:

- The process binds `--addr` (env `BN_DASHBOARD_ADDR`), resolving **flag >
  `BN_DASHBOARD_ADDR` > the loopback default `127.0.0.1:8080`**. The **default** is a
  loopback literal, pinned by the `test_default_addr_is_a_loopback_ip_literal` guard
  (`analysis/dashboard/tests/test_addr.py`); keep it
  that way. (The app does not hard-refuse a non-loopback override — `analysis.dashboard.addr`
  exposes `host_is_loopback_literal` for that check, but `main()` binds whatever is resolved —
  so overriding `--addr` to a routable address is on the operator; don't.)
- It renders SECRET material, so the exposure model is an **SSH tunnel**, never a
  public bind.

## Running it

Build the bias SQLite, optionally the separate correlations SQLite, then serve them:

```bash
# 1. Build the dashboard-owned SQLite (the sole Postgres reader, read-only):
pixi run analyze --sqlite /tmp/dashboard.sqlite --jobs 4
# 2. (Optional) build the correlations SQLite — the heavier exhaustive hunt (its own command):
pixi run correlate --sqlite /tmp/correlations.sqlite --jobs 4
# 3. Serve read-only, loopback-only (pass --correlations to light up the correlation views):
pixi run dashboard --sqlite /tmp/dashboard.sqlite --correlations /tmp/correlations.sqlite
# then open http://127.0.0.1:8080
```

`--sqlite` defaults to `analysis/dashboard.sqlite` (the same default `analyze` writes).
`--correlations` (flag > `BN_DASHBOARD_CORRELATIONS`) is optional — omit it and the
correlation-backed views are empty with a "correlations not loaded" badge; a *configured-but-
missing* file fails loud.
Because the bind is loopback-only, reach it over an SSH tunnel to the controller host:

```bash
ssh -L 8080:127.0.0.1:8080 <controller-host>
# then open http://127.0.0.1:8080
```
