"""CLI for the paper-table LaTeX writer.

    python -m analysis.tables [--pg-url DSN] [--sqlite PATH] [--out PATH]
    # e.g. via pixi:  pixi run tables --sqlite /tmp/dashboard.sqlite --out paper/tables/sources.tex

Reads the compromise columns from an ``analyze``-built ``--sqlite`` and the population +
targeting facts from ``--pg-url`` (both read-only), and writes the ``tab:signature_sources``
LaTeX ``table*`` fragment to ``--out`` (``-`` = stdout). ``--pg-url`` layers
flag > ``BN_PG_URL`` env > the compose stack's default DSN, matching ``analyze``.

Rows, labels, curves, and the population counts are all DB-derived (a ``GROUP BY source,
algo, curve`` over ``bn.keys``, the ``@pooled`` sentinel excluded); nothing is hardcoded.
Any warnings (a recovered ``(source, algo)`` with no ``bn.keys`` population row) are logged,
and the render fails loud if a recovered finding falls outside every compromise column. This
PG read is a documented interim (a planned refactor folds it into an ``analyze``-built
``source_overview`` so this writer can go SQLite-only).
"""

from __future__ import annotations

import argparse
import logging
import pathlib
import sys

import psycopg

from analysis.analyze import store
from analysis.analyze.config import DEFAULT_PG_URL, PG_URL_ENV, env_default
from analysis.tables import signature_sources

log = logging.getLogger("analysis.tables")

DEFAULT_SQLITE_PATH = "analysis/dashboard.sqlite"
DEFAULT_OUT_PATH = "signature_sources.tex"


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="python -m analysis.tables", description=__doc__)
    parser.add_argument(
        "--pg-url",
        default=env_default(PG_URL_ENV, DEFAULT_PG_URL),
        help=f"PostgreSQL DSN, read read-only (default: ${PG_URL_ENV}, else {DEFAULT_PG_URL})",
    )
    parser.add_argument(
        "--sqlite",
        default=DEFAULT_SQLITE_PATH,
        help=f"analyze-built SQLite to read read-only (default: {DEFAULT_SQLITE_PATH})",
    )
    parser.add_argument(
        "--out",
        default=DEFAULT_OUT_PATH,
        help=f"output .tex path, or '-' for stdout (default: {DEFAULT_OUT_PATH})",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")
    args = build_parser().parse_args(sys.argv[1:] if argv is None else argv)

    if not args.pg_url.strip():
        raise SystemExit("error: --pg-url was given but is blank")
    if not args.sqlite.strip():
        raise SystemExit("error: --sqlite was given but is blank")
    if not args.out.strip():
        raise SystemExit("error: --out was given but is blank")

    sqlite_conn = store.connect(args.sqlite)
    try:
        with psycopg.connect(args.pg_url) as pg_conn:
            pg_conn.read_only = True
            latex, warnings = signature_sources.build(sqlite_conn, pg_conn)
    finally:
        sqlite_conn.close()

    for warning in warnings:
        log.warning("%s", warning)

    if args.out == "-":
        sys.stdout.write(latex)
    else:
        pathlib.Path(args.out).write_text(latex, encoding="utf-8")
        log.info("wrote %s", args.out)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
