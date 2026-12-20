"""CLI for the fingerprint fact blocks (Findings section; needs Postgres + the analyze SQLite).

    python -m analysis.fingerprint [--sqlite PATH] [--correlations PATH] [--pg-url DSN]
                                   [--sources S,...] [--out PATH]
    # e.g. via pixi:  pixi run fingerprint --sqlite /tmp/dashboard.sqlite \
    #                     --correlations /tmp/correlations.sqlite --out paper/findings/facts.md

For each source, reconstructs per-key evidence (bias + full signature history from Postgres +
confirmed structures) and writes per-fingerprint fact blocks (Markdown) to ``--out`` (``-`` =
stdout). ``--correlations`` is optional; without it the igo/cross-field auto-split is skipped.
"""

from __future__ import annotations

import argparse
import logging
import pathlib
import sqlite3
import sys
import urllib.parse

import psycopg

from analysis.analyze.config import DEFAULT_PG_URL, PG_URL_ENV, env_default
from analysis.fingerprint import catalog as catalog_mod
from analysis.fingerprint import funds as funds_mod
from analysis.fingerprint import report, rollup

log = logging.getLogger("analysis.fingerprint")

DEFAULT_SQLITE_PATH = "analysis/dashboard.sqlite"
DEFAULT_SOURCES = "bitcoin,eth-mainnet"
DEFAULT_KNOWN_NONCES = str(
    pathlib.Path(__file__).resolve().parents[2] / "config" / "known-nonces.json"
)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="python -m analysis.fingerprint", description=__doc__)
    parser.add_argument(
        "--sqlite",
        default=DEFAULT_SQLITE_PATH,
        help=f"analyze-built SQLite, read read-only (default: {DEFAULT_SQLITE_PATH})",
    )
    parser.add_argument(
        "--correlations",
        default=None,
        help="correlations.sqlite for the igo/cross-field structures (optional; read-only)",
    )
    parser.add_argument(
        "--pg-url",
        default=env_default(PG_URL_ENV, DEFAULT_PG_URL),
        help=f"PostgreSQL DSN, read read-only (default: ${PG_URL_ENV}, else {DEFAULT_PG_URL})",
    )
    parser.add_argument(
        "--sources",
        default=DEFAULT_SOURCES,
        help=f"comma-separated sources (default: {DEFAULT_SOURCES})",
    )
    parser.add_argument(
        "--known-nonces",
        default=DEFAULT_KNOWN_NONCES,
        help=f"known/suspicious nonce catalog JSON (default: {DEFAULT_KNOWN_NONCES})",
    )
    parser.add_argument(
        "--funds-dir",
        default=None,
        help="dir of funds-<chain>.sqlite for value-at-risk per group (optional; read-only)",
    )
    parser.add_argument(
        "--out",
        default="-",
        help="output Markdown path, or '-' for stdout (default: -)",
    )
    return parser


def _read_only(path: str) -> sqlite3.Connection:
    uri = "file:" + urllib.parse.quote(str(pathlib.Path(path).resolve())) + "?mode=ro"
    conn = sqlite3.connect(uri, uri=True)
    conn.row_factory = sqlite3.Row
    conn.execute("SELECT 1")
    return conn


def main(argv: list[str] | None = None) -> int:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")
    args = build_parser().parse_args(sys.argv[1:] if argv is None else argv)
    if not args.sqlite.strip() or not args.pg_url.strip():
        raise SystemExit("error: --sqlite and --pg-url must be non-empty")
    sources = [s.strip() for s in args.sources.split(",") if s.strip()]
    if not sources:
        raise SystemExit("error: --sources resolved to nothing")

    catalog = catalog_mod.load_catalog(args.known_nonces) if args.known_nonces else None
    dash_conn = _read_only(args.sqlite)
    corr_conn = _read_only(args.correlations) if args.correlations else None
    try:
        all_facts = []
        with psycopg.connect(args.pg_url) as pg_conn:
            pg_conn.read_only = True
            for source in sources:
                funds_by_key = funds_mod.load_source_funds(args.funds_dir, source)
                evidences = rollup.build_evidence(
                    dash_conn,
                    corr_conn,
                    pg_conn,
                    source,
                    catalog=catalog,
                    funds_by_key=funds_by_key,
                )
                facts = rollup.rollup(evidences)
                all_facts += facts
                log.info("%s: %d keys -> %d fingerprint groups", source, len(evidences), len(facts))
    finally:
        dash_conn.close()
        if corr_conn is not None:
            corr_conn.close()

    markdown = report.render_markdown(all_facts)
    if args.out == "-":
        sys.stdout.write(markdown)
    else:
        out = pathlib.Path(args.out)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(markdown, encoding="utf-8")
        log.info("wrote %s", out)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
