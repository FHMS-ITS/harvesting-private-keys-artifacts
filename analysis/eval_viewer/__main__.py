"""CLI for the HNP manual-eval viewer (eval-viewer plan).

    python -m analysis.eval_viewer [<work_dir>] [--sqlite PATH] [--correlations PATH]
                                    [--funds-dir DIR] [--known-nonces PATH]
                                    [--review-db PATH] [--addr HOST:PORT]

Serves a loopback-only reactive UI **offline** over the analyze + correlations + funds SQLites
(no Postgres). Steps through each HNP-broken key to accept or flag its fingerprint grouping,
writing verdicts + overrides to a sidecar ``manual-eval.sqlite`` (the ONLY file written). It
renders SECRET material (recovered keys, nonces), so the default bind is loopback, reached over
an SSH tunnel — never a public bind.

The optional ``<work_dir>`` positional is a directory holding the build artifacts
(``dashboard.sqlite``, ``correlations.sqlite``, a ``funds/`` subdir of ``funds-*.sqlite``) and
the review sidecar (``manual-eval.sqlite``); it overrides the per-flag defaults for those four
paths, so a whole
review session is self-contained in one directory — e.g.
``pixi run eval-viewer artifacts_2026-08-18-153428/``. Explicit ``--sqlite`` / ``--correlations``
/ ``--funds-dir`` / ``--review-db`` flags still win over ``<work_dir>``. ``--known-nonces`` is
NOT ``<work_dir>``-based (the catalog is shared, not a per-run artifact).

``--correlations`` and ``--known-nonces`` feed the fingerprint grouping's structural / known-value
auto-split. An EXPLICIT flag pointing at a missing file fails loud (a typo); a missing DEFAULT (or
a missing ``<work_dir>/<basename>``) degrades that split off with a warning (the grouping then
matches the paper only where those inputs weren't needed).
"""

from __future__ import annotations

import argparse
import logging
import os
import pathlib
import sys

from analysis.dashboard.addr import host_is_loopback_literal, split_host_port
from analysis.eval_viewer import review
from analysis.eval_viewer.app import serve
from analysis.eval_viewer.data import Dataset

log = logging.getLogger("analysis.eval_viewer")

DEFAULT_SQLITE_PATH = "analysis/dashboard.sqlite"
DEFAULT_CORRELATIONS = "analysis/correlations.sqlite"
DEFAULT_FUNDS_DIR = "analysis"
DEFAULT_KNOWN_NONCES = "config/known-nonces.json"
DEFAULT_REVIEW_DB = "analysis/manual-eval.sqlite"
DEFAULT_ADDR = "127.0.0.1:8090"
ADDR_ENV = "BN_EVAL_VIEWER_ADDR"

_WORK_DIR_FILES = {
    "sqlite": "dashboard.sqlite",
    "correlations": "correlations.sqlite",
    "review_db": "manual-eval.sqlite",
}


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="python -m analysis.eval_viewer", description=__doc__)
    p.add_argument(
        "work_dir",
        nargs="?",
        default=None,
        help="directory holding dashboard.sqlite, correlations.sqlite, a funds/ subdir of "
        "funds-*.sqlite, and manual-eval.sqlite — overrides the per-flag defaults (explicit "
        "flags still win)",
    )
    p.add_argument(
        "--sqlite",
        default=None,
        help=f"analyze-built dashboard.sqlite, read-only "
        f"(default: <work_dir>/dashboard.sqlite, else {DEFAULT_SQLITE_PATH})",
    )
    p.add_argument(
        "--correlations",
        default=None,
        help=f"correlate-built correlations.sqlite "
        f"(default: <work_dir>/correlations.sqlite, else {DEFAULT_CORRELATIONS} if present)",
    )
    p.add_argument(
        "--funds-dir",
        default=None,
        help=f"directory of funds-<chain>.sqlite files "
        f"(default: <work_dir>/funds if given, else {DEFAULT_FUNDS_DIR})",
    )
    p.add_argument(
        "--known-nonces",
        default=None,
        help=f"known-nonce catalog JSON (default: {DEFAULT_KNOWN_NONCES} if present; "
        f"NOT <work_dir>-based — the catalog is shared)",
    )
    p.add_argument(
        "--review-db",
        default=None,
        help=f"writable verdict + override sidecar "
        f"(default: <work_dir>/manual-eval.sqlite, else {DEFAULT_REVIEW_DB})",
    )
    p.add_argument(
        "--addr",
        default=None,
        help=f"loopback bind host:port (default: ${ADDR_ENV}, else {DEFAULT_ADDR})",
    )
    return p


def _resolve_addr(flag: str | None, env: str | None) -> tuple[str, int]:
    for candidate in (flag, env, DEFAULT_ADDR):
        if candidate and candidate.strip():
            return split_host_port(candidate.strip())
    raise AssertionError("unreachable: DEFAULT_ADDR is a non-blank constant")


def _check_work_dir(work_dir: str | None) -> str | None:
    if work_dir is None:
        return None
    if not work_dir.strip():
        raise SystemExit("error: <work_dir> was given but is blank")
    return work_dir


def _resolve_sqlite(explicit: str | None, work_dir: str | None) -> str:
    if explicit is not None:
        if not explicit.strip():
            raise SystemExit("error: --sqlite was given but is blank")
        path = explicit
    elif work_dir is not None:
        path = os.path.join(work_dir, _WORK_DIR_FILES["sqlite"])
    else:
        path = DEFAULT_SQLITE_PATH
    if not pathlib.Path(path).is_file():
        raise SystemExit(f"error: --sqlite not found: {path}")
    return path


def _resolve_optional_file(
    explicit: str | None, work_dir: str | None, key: str, default: str, label: str
) -> str | None:
    if explicit is not None:
        if not explicit.strip():
            raise SystemExit(f"error: --{label} was given but is blank")
        if not pathlib.Path(explicit).is_file():
            raise SystemExit(f"error: --{label} file not found: {explicit}")
        return explicit
    candidate = os.path.join(work_dir, _WORK_DIR_FILES[key]) if work_dir is not None else default
    if pathlib.Path(candidate).is_file():
        return candidate
    log.warning("%s not found (%s) — its grouping contribution is disabled", label, candidate)
    return None


def _resolve_funds_dir(explicit: str | None, work_dir: str | None) -> str | None:
    if explicit is not None:
        if not explicit.strip():
            raise SystemExit("error: --funds-dir was given but is blank")
        return explicit
    return os.path.join(work_dir, "funds") if work_dir is not None else DEFAULT_FUNDS_DIR


def _resolve_review_db(explicit: str | None, work_dir: str | None) -> str:
    if explicit is not None:
        if not explicit.strip():
            raise SystemExit("error: --review-db was given but is blank")
        return explicit
    if work_dir is not None:
        return os.path.join(work_dir, _WORK_DIR_FILES["review_db"])
    return DEFAULT_REVIEW_DB


def main(argv: list[str] | None = None) -> int:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")
    args = build_parser().parse_args(sys.argv[1:] if argv is None else argv)
    work_dir = _check_work_dir(args.work_dir)

    sqlite = _resolve_sqlite(args.sqlite, work_dir)
    correlations = _resolve_optional_file(
        args.correlations, work_dir, "correlations", DEFAULT_CORRELATIONS, "correlations"
    )
    known = _resolve_optional_file(
        args.known_nonces, None, "known-nonces", DEFAULT_KNOWN_NONCES, "known-nonces"
    )
    funds_dir = _resolve_funds_dir(args.funds_dir, work_dir)
    review_db = _resolve_review_db(args.review_db, work_dir)

    host, port = _resolve_addr(args.addr, os.environ.get(ADDR_ENV))
    if not host_is_loopback_literal(host):
        log.warning(
            "bind %s:%d is NOT a loopback literal — this UI renders secret material; "
            "prefer 127.0.0.1 and an SSH tunnel",
            host,
            port,
        )

    review_conn = review.connect(review_db)
    review.ensure_schema(review_conn)
    dataset = Dataset(
        sqlite,
        review_conn=review_conn,
        correlations_path=correlations,
        funds_dir=funds_dir,
        catalog_path=known,
    )
    log.info(
        "eval-viewer: %d HNP keys; listening on %s:%d (loopback-only; reach via SSH tunnel)",
        len(dataset.items),
        host,
        port,
    )
    serve(dataset, review_conn, review_db_path=review_db, host=host, port=port)
    return 0


if __name__ in {"__main__", "__mp_main__"}:
    raise SystemExit(main())
