# `analysis/` — read-side analysis algorithms (on-demand)

The read-side analysis surface is the **on-demand `analyze` build**:
a Python
command that recomputes each recovered key's read-side products — nonce and bias
classification — into a dashboard-owned **SQLite** file that a
loopback-only **Flask** app serves (correlation leads come from the separate
`pixi run correlate` build, which the dashboard attaches). There are **no** live Postgres writeback workers and
**no** `bn.analysis_*` tables: the earlier writeback path, its `LISTEN`/`NOTIFY`
scaffolding, and the writeback tables were retired. Build it with
`pixi run analyze` (→ SQLite) and view it with `pixi run dashboard`; the
vulnerable-funds/USD breadth is a separate on-demand `pixi run report-funds <chain>`
command. A separate ad-hoc
utility, `pixi run nonce-lookup` (`analysis/nonce_lookup/`), scans `bn.signatures`
read-only for every signature using a given nonce (exact count by `--r` or a derived
`--nonce`); see [the reference](../docs/reference/analysis.md#nonce-lookup-bnsignatures-scan).

The algorithms run in the lean, DuckDB/pyarrow-free `analysis-writeback` pixi env:

```bash
pixi install -e analysis-writeback
pixi run -e analysis-writeback writeback-test   # pytest across the analysis/ modules
pixi run -e analysis-writeback writeback-lint   # ruff check + format --check
```

`writeback-lint` is wired into `pixi run check`; `writeback-test` into `pixi run
all`.

## The pure algorithms (driven by the `analyze` build)

- `bundle/curves.py` — the pyarrow-free `curve -> field_bytes` / `curve -> n`
  maps + the frozen bias-class vocabulary, pinned against `internal/curve/curve.go`
  and `internal/eddsa/eddsa.go` (and read as text by the Rust `curve-ops`
  anti-drift test).
- `nspace.py` — pure big-int / nonce-space (n-space) helpers (`blob_to_int`,
  `top_bits_nspace`, `bottom_bits`, `nonce_bits_nspace`, `nonce_value_nspace`,
  `igo_constant`); the arithmetic the classifier and matcher fold over.
- `classification/classify.py` — the pure, exact bias classifier (`classify`):
  empirical findings decoupled from the attack's recorded params.
  `classification/nonce.py` — the per-algo nonce recompute (`recompute_nonce`).
  Both run on-demand by the `analyze` command.
- `correlations/` — the ungated structural-leads search: `matcher.py` (the
  free-floating / exact / longest bit-run matcher), `hashes.py` (the family-A
  hash menu, incl. genuine Ethereum **keccak256** via `pycryptodome`),
  `rfc6979.py` (genuine RFC 6979 + broken-variant nonce predictions), `targets.py`
  (per-key-constant vs per-signature target assembly). Assembled and run by
  `writeback/correlation.py`'s `signature_leads` matcher, which the standalone
  `correlate` command invokes (the `analyze` build no longer runs the hunt).

## The correlation helpers (`writeback/`)

The lean package that survived the retirement of the live writeback path — pure, Postgres-free, consumed by the `analyze` and `correlate` builds (and the funds
report, tables and nonce lookup):

- `writeback/correlation.py` — the in-memory correlation-leads matcher
  (`signature_leads`) over each recovered key's recomputed nonces and candidate
  targets; no psycopg, no Postgres.
- `writeback/codes.py` — the fail-loud PG int-code → curve-name map for the read
  boundary (decodes `bn.pubkeys.curve` SMALLINTs; errors on an unknown / zero-value
  code, never a guessed default).
- `writeback/config.py` — the single documented correlation noise-floor default
  (`BN_ANALYSIS_CORRELATION_FLOOR_BITS` override).

## Tests

`writeback-test` runs the Python suites across the `analysis/` modules in the
`analysis-writeback` env: the correlation / algorithm tests under `writeback/tests/`
(correlation, matcher, hashes, rfc6979, bip340, igo, targets, bigint, schema-maps, codes),
the classifier / nonce tests under `classification/tests/`, the `analyze` / `correlate` /
`dashboard` / `eval_viewer` / `figures` / `fingerprint` / `funds` / `nonce_lookup` /
`numbers` / `paper_artifacts` / `scatter` / `seed` / `tables` suites alongside their
modules, and `analysis/tests/`.
