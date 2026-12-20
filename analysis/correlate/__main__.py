"""CLI for the on-demand correlation hunt (recovered-keys dashboard read side).

    python -m analysis.correlate [--pg-url DSN] [--sqlite PATH] [--jobs N]
    # e.g. via pixi:  pixi run correlate --sqlite /tmp/correlations.sqlite --jobs 64

Reads the recovered keys **read-only** from ``--pg-url``, recomputes each signature's nonce,
and runs the exhaustive per-signature correlation hunt — every nonce (both ±k orientations)
against the family-A hash menu, the family-D cross-field values, and the rfc6979 nonce
predictions — emitting one longest ``>= floor`` bit-run per ``(signature, target, orientation)``
as a lead. It writes a **separate** ``correlations.sqlite`` (NOT ``analyze``'s
``dashboard.sqlite``): the hunt is the dominant compute cost and is irrelevant to bias
classification / the paper numbers, so it is its own on-demand artifact, keyed by the natural
signature identity ``(pubkey, source, r, msg_hash)`` so the dashboard can ``ATTACH`` it and join to
``dashboard.sqlite``'s signatures.

Incremental (a re-run recomputes only scopes whose ``signature_count`` changed) and parallel
(``--jobs``). CPU-bound and embarrassingly parallel — on an idle box pass a high ``--jobs``.
``--pg-url`` layers **flag > ``BN_PG_URL`` env var > the compose stack's default DSN**
(read-only, so a wrong DSN fails loud at connect). The significance floor is env-only
(``BN_ANALYSIS_CORRELATION_FLOOR_BITS``, default 32). A re-run refuses to resume an existing
``correlations.sqlite`` built at a different floor — pass ``--rebuild``. See ``--help``.
"""

from __future__ import annotations

import argparse
import logging
import os
import sys

from analysis.analyze.config import DEFAULT_PG_URL, PG_URL_ENV, AnalyzeConfig, env_default
from analysis.correlate import build

log = logging.getLogger("analysis.correlate")

DEFAULT_SQLITE_PATH = "analysis/correlations.sqlite"

_DEFAULT_JOBS = min(8, os.cpu_count() or 1)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="python -m analysis.correlate", description=__doc__)
    parser.add_argument(
        "--pg-url",
        default=env_default(PG_URL_ENV, DEFAULT_PG_URL),
        help=f"PostgreSQL DSN, read read-only (default: ${PG_URL_ENV}, else {DEFAULT_PG_URL})",
    )
    parser.add_argument(
        "--sqlite",
        default=DEFAULT_SQLITE_PATH,
        help=f"correlations SQLite file to build (default: {DEFAULT_SQLITE_PATH})",
    )
    parser.add_argument(
        "--jobs",
        type=int,
        default=_DEFAULT_JOBS,
        help=(
            f"worker processes for the per-scope fan-out (default: {_DEFAULT_JOBS}; raise it "
            "toward the free core count on an idle box — the hunt is the dominant analysis cost)"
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
        help="delete --sqlite and rebuild it from scratch instead of incrementally",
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
        "built %s: %d scopes correlated, %d skipped (unchanged), %d total scopes",
        cfg.sqlite_path,
        summary.correlated,
        summary.skipped,
        summary.total_scopes,
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
