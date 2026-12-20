"""CLI for the on-demand analysis build (recovered-keys dashboard).

    python -m analysis.analyze [--pg-url DSN] [--sqlite PATH] [--jobs N]
    # e.g. via pixi:  pixi run analyze --sqlite /tmp/dashboard.sqlite --jobs 4

Reads the recovered keys **read-only** from ``--pg-url``, recomputes each signature's
nonce, classifies the bias per break-class, and writes base facts + results
into ``--sqlite``. Incremental (a re-run recomputes only keys whose ``signature_count``
changed) and parallel (``--jobs``). The Flask dashboard serves read-only over
the SQLite; this command is the sole Postgres reader and never writes it.

The exhaustive per-signature correlation-lead hunt no longer runs here — it is the
standalone ``correlate`` command (:mod:`analysis.correlate`), which writes a separate
``correlations.sqlite`` the dashboard ATTACHes; this build has no ``correlation_lead`` table.

``--pg-url`` layers **flag > ``BN_PG_URL`` env var > the compose stack's default DSN**
(read-only, so a wrong DSN fails loud at connect). The classifier's leftover-orientation
significance floor is env-only (``BN_ANALYSIS_CORRELATION_FLOOR_BITS``, default 32). See
``--help``.
"""

from __future__ import annotations

import argparse
import logging
import os
import sys

from analysis.analyze import build
from analysis.analyze.config import DEFAULT_PG_URL, PG_URL_ENV, AnalyzeConfig, env_default

log = logging.getLogger("analysis.analyze")

DEFAULT_SQLITE_PATH = "analysis/dashboard.sqlite"

_DEFAULT_JOBS = min(8, os.cpu_count() or 1)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="python -m analysis.analyze", description=__doc__)
    parser.add_argument(
        "--pg-url",
        default=env_default(PG_URL_ENV, DEFAULT_PG_URL),
        help=f"PostgreSQL DSN, read read-only (default: ${PG_URL_ENV}, else {DEFAULT_PG_URL})",
    )
    parser.add_argument(
        "--sqlite",
        default=DEFAULT_SQLITE_PATH,
        help=f"dashboard-owned SQLite file to build (default: {DEFAULT_SQLITE_PATH})",
    )
    parser.add_argument(
        "--jobs",
        type=int,
        default=_DEFAULT_JOBS,
        help=(
            f"worker processes for the per-scope fan-out (default: {_DEFAULT_JOBS}; raise it "
            "toward the free core count on an idle box for a much faster build)"
        ),
    )
    parser.add_argument(
        "--sources",
        "--source",
        dest="sources",
        default="",
        metavar="a,b,…",
        help="comma-separated source names to include (default: all available)",
    )
    parser.add_argument(
        "--algos",
        "--algo",
        dest="algos",
        default="",
        metavar="ecdsa,…",
        help="comma-separated algo names ecdsa/schnorr/eddsa to include (default: all available)",
    )
    parser.add_argument(
        "--curves",
        "--curve",
        dest="curves",
        default="",
        metavar="secp256k1,…",
        help="comma-separated curve names to include, e.g. secp256k1 (default: all available)",
    )
    parser.add_argument(
        "--rebuild",
        action="store_true",
        help=(
            "delete --sqlite and rebuild it from scratch instead of incrementally. Required "
            "the first time a pre-existing --sqlite predates a schema addition whose value "
            "an incremental build cannot backfill (e.g. finding.window_offset) — the build "
            "refuses to run incrementally over such a file and asks for --rebuild instead"
        ),
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")
    args = build_parser().parse_args(sys.argv[1:] if argv is None else argv)

    if not args.pg_url.strip():
        raise SystemExit("error: --pg-url was given but is blank")
    if not args.sqlite.strip():
        raise SystemExit("error: --sqlite was given but is blank")
    if args.jobs < 1:
        raise SystemExit(f"error: --jobs must be >= 1, got {args.jobs}")

    cfg = AnalyzeConfig.from_args(args)
    summary = build.run(cfg)
    log.info(
        "built %s: %d scopes analyzed, %d skipped (unchanged), %d total keys",
        cfg.sqlite_path,
        summary.analyzed,
        summary.skipped,
        summary.total_scopes,
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
