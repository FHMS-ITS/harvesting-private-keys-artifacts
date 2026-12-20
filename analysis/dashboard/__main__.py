"""CLI for the recovered-keys dashboard.

    python -m analysis.dashboard [--sqlite PATH] [--correlations PATH] [--addr HOST:PORT]
    # e.g. via pixi:  pixi run dashboard --sqlite /tmp/dashboard.sqlite \
    #                   --correlations /tmp/correlations.sqlite

Serves a loopback-only web UI **read-only** over an analyze-built SQLite. It
renders SECRET material (recovered keys, nonces), so the default bind is loopback and the
exposure model is an SSH tunnel (``ssh -L 8080:127.0.0.1:8080 <host>``) — never a public
bind. ``--addr`` layers flag > ``BN_DASHBOARD_ADDR`` env > the loopback default.

``--correlations`` (flag > ``BN_DASHBOARD_CORRELATIONS`` env) points at a ``correlate``-built
``correlations.sqlite`` (:mod:`analysis.correlate`); given, the correlation views light up
(ATTACHed read-only, joined on the signature content key). Omitted, those views are empty.
"""

from __future__ import annotations

import argparse
import logging
import os
import pathlib
import sys

from analysis.dashboard.addr import ADDR_ENV, DEFAULT_ADDR, resolve_addr
from analysis.dashboard.app import create_app

log = logging.getLogger("analysis.dashboard")

DEFAULT_SQLITE_PATH = "analysis/dashboard.sqlite"
CORRELATIONS_ENV = "BN_DASHBOARD_CORRELATIONS"


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="python -m analysis.dashboard", description=__doc__)
    parser.add_argument(
        "--sqlite",
        default=DEFAULT_SQLITE_PATH,
        help=f"analyze-built SQLite to serve read-only (default: {DEFAULT_SQLITE_PATH})",
    )
    parser.add_argument(
        "--correlations",
        default=None,
        help=(
            "optional correlate-built correlations.sqlite to ATTACH read-only "
            f"(default: ${CORRELATIONS_ENV}, else off — correlation views empty)"
        ),
    )
    parser.add_argument(
        "--addr",
        default=None,
        help=f"loopback bind host:port (default: ${ADDR_ENV}, else {DEFAULT_ADDR})",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")
    args = build_parser().parse_args(sys.argv[1:] if argv is None else argv)
    if not args.sqlite.strip():
        raise SystemExit("error: --sqlite was given but is blank")
    if args.correlations is not None and not args.correlations.strip():
        raise SystemExit("error: --correlations was given but is blank")
    correlations = args.correlations or os.environ.get(CORRELATIONS_ENV) or None
    if correlations is not None and not pathlib.Path(correlations).is_file():
        raise SystemExit(f"error: --correlations file not found: {correlations}")
    host, port = resolve_addr(args.addr, os.environ.get(ADDR_ENV))
    app = create_app(args.sqlite, correlations_path=correlations)
    log.info("dashboard listening on %s:%d (loopback-only; reach via SSH tunnel)", host, port)
    app.run(host=host, port=port)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
