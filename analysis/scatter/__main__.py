"""CLI for the per-key bias scatter figures (Findings section; needs Postgres + the analyze SQLite).

    python -m analysis.scatter [--sqlite PATH] [--pg-url DSN] [--sources S,...] [--out DIR]
    # e.g. via pixi:  pixi run scatter --sqlite /tmp/dashboard.sqlite --out paper/figures/

    pixi run scatter --sqlite /tmp/dashboard.sqlite --no-pg --out paper/figures/

For each source, reads the biased keys from an ``analyze``-built ``--sqlite`` (read-only) and each
key's full signature history from Postgres ``--pg-url`` (read-only), then writes one figure per
(chain, algorithm) to ``--out``. x = block/slot height by default; ``--x-axis time`` switches to a
wall-clock-time x-axis (one figure per (chain, algorithm)) — needs local full-node JSON-RPC for the
source (Bitcoin: ``BN_BTC_RPC_URL`` / ``BN_BTC_RPC_AUTH``; Ethereum: ``BN_ETH_RPC_URL``; see
:mod:`analysis.block_time`). All of a source's distinct heights resolve in one concurrent batch; a
single block the node can't serve is filled by interpolation from its neighbours, but a node that
serves *no* block fails loud (a paper figure with a wholly-invented x-axis is worse than no figure).
A signature with no block height stays off the x-axis either way. We only observe *broken* keys, so
this is the temporal distribution of the broken population, not a hit-rate.

``--no-pg`` skips Postgres and reads each key's signatures from the analyze SQLite's
``signature`` table instead — equivalent over a fresh SQLite (the build already persisted the
recomputed nonces and block heights). Use when Postgres is down or the SQLite is known fresh.
"""

from __future__ import annotations

import argparse
import logging
import pathlib
import sqlite3
import sys
import urllib.parse
from dataclasses import dataclass
from typing import Literal

import psycopg

from analysis import block_time
from analysis.analyze.config import DEFAULT_PG_URL, PG_URL_ENV, env_default
from analysis.scatter import extract, plot

log = logging.getLogger("analysis.scatter")

DEFAULT_SQLITE_PATH = "analysis/dashboard.sqlite"
DEFAULT_OUT_DIR = "paper/figures"


@dataclass(frozen=True)
class ChainSpec:
    display: str
    height_bin: int
    time_bin_days: int = 7


CHAINS: dict[str, ChainSpec] = {
    "bitcoin": ChainSpec("Bitcoin", 1_000),
    "eth-mainnet": ChainSpec("Ethereum", 50_000),
}
DEFAULT_SOURCES = "bitcoin,eth-mainnet"


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="python -m analysis.scatter", description=__doc__)
    parser.add_argument(
        "--sqlite",
        default=DEFAULT_SQLITE_PATH,
        help=f"analyze-built SQLite, read read-only (default: {DEFAULT_SQLITE_PATH})",
    )
    parser.add_argument(
        "--pg-url",
        default=env_default(PG_URL_ENV, DEFAULT_PG_URL),
        help=f"PostgreSQL DSN, read read-only (default: ${PG_URL_ENV}, else {DEFAULT_PG_URL})",
    )
    parser.add_argument(
        "--no-pg",
        action="store_true",
        help=(
            "read only from --sqlite (the analyze build's signature table); skip Postgres. "
            "Use when the dashboard SQLite is fresh (e.g. right after paper-artifacts); an "
            "older SQLite may miss signatures ingested since its build."
        ),
    )
    parser.add_argument(
        "--sources",
        default=DEFAULT_SOURCES,
        help=f"comma-separated sources to render (default: {DEFAULT_SOURCES})",
    )
    parser.add_argument(
        "--out",
        default=DEFAULT_OUT_DIR,
        help=f"output directory for the figures (default: {DEFAULT_OUT_DIR})",
    )
    parser.add_argument(
        "--x-axis",
        choices=("height", "time"),
        default="height",
        help=(
            "x-axis: chain-native block/slot height (default) or wall-clock time. ``time`` needs "
            "local full-node JSON-RPC for each source (see analysis.block_time); an unfetchable "
            "block is interpolated from its neighbours, but a node serving no block fails loud."
        ),
    )
    return parser


def _read_only_sqlite(path: str) -> sqlite3.Connection:
    uri = "file:" + urllib.parse.quote(str(pathlib.Path(path).resolve())) + "?mode=ro"
    conn = sqlite3.connect(uri, uri=True)
    conn.row_factory = sqlite3.Row
    conn.execute("SELECT 1")
    return conn


def main(argv: list[str] | None = None) -> int:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")
    args = build_parser().parse_args(sys.argv[1:] if argv is None else argv)
    checks = [("--sqlite", args.sqlite), ("--out", args.out)]
    if not args.no_pg:
        checks.append(("--pg-url", args.pg_url))
    for name, value in checks:
        if not value.strip():
            raise SystemExit(f"error: {name} was given but is blank")
    sources = [s.strip() for s in args.sources.split(",") if s.strip()]
    if not sources:
        raise SystemExit("error: --sources resolved to nothing")
    unknown = [s for s in sources if s not in CHAINS]
    if unknown:
        raise SystemExit(
            f"error: no chain spec (display + height bin) for {unknown}; known: {sorted(CHAINS)}"
        )

    try:
        sqlite_conn = _read_only_sqlite(args.sqlite)
    except sqlite3.OperationalError as exc:
        raise SystemExit(f"error: cannot open --sqlite {args.sqlite!r} read-only: {exc}") from exc

    out_dir = pathlib.Path(args.out)
    out_dir.mkdir(parents=True, exist_ok=True)
    axis: Literal["height", "time"] = args.x_axis
    if axis == "time":
        loaded = block_time.load_cache()
        log.info(
            "block-time cache: %d entries loaded from %s", loaded, block_time.DEFAULT_CACHE_PATH
        )
    try:
        if args.no_pg:
            log.info("Postgres skipped (--no-pg): reading signatures from %s", args.sqlite)
            for source in sources:
                _render_source(sqlite_conn, source, CHAINS[source], out_dir, axis=axis)
        else:
            with psycopg.connect(
                args.pg_url, autocommit=True, options="-c default_transaction_read_only=on"
            ) as pg_conn:
                for source in sources:
                    _render_source(
                        sqlite_conn, source, CHAINS[source], out_dir, axis=axis, pg_conn=pg_conn
                    )
    finally:
        sqlite_conn.close()
        if axis == "time":
            total = block_time.save_cache()
            log.info(
                "block-time cache: %d entries persisted to %s", total, block_time.DEFAULT_CACHE_PATH
            )
    return 0


def _render_source(
    sqlite_conn: sqlite3.Connection,
    source: str,
    spec: ChainSpec,
    out_dir: pathlib.Path,
    *,
    axis: Literal["height", "time"] = "height",
    pg_conn: psycopg.Connection | None = None,
) -> None:
    records = (
        extract.extract_sqlite(sqlite_conn, source, axis=axis)
        if pg_conn is None
        else extract.extract(sqlite_conn, pg_conn, source, axis=axis)
    )
    if not records:
        log.warning("%s: no biased keys with signatures — nothing to render", source)
        return
    written = plot.render_chain(
        records,
        chain_display=spec.display,
        height_bin=spec.height_bin,
        time_bin_days=spec.time_bin_days,
        out_stem=str(out_dir / f"scatter-{source}"),
        source=source,
        axis=axis,
    )
    names = [pathlib.Path(w).name for w in written]
    log.info("%s: %d keys -> %s", source, len(records), names)


if __name__ == "__main__":
    raise SystemExit(main())
